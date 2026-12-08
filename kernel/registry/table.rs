//! Query tables: `RtlQueryRegistryValues` and
//! `RtlQueryRegistryValuesEx`.
//!
//! `nk_registry::query` decides what a table asks for, one action at a time.
//! This file copies the caller's table, reads the registry for the
//! query, and does each action: calls the driver's routine, writes
//! through an entry's pointer, deletes a value.
//!
//! A routine may raise an exception that a handler beneath the caller
//! takes; the call into it is then unwound and never returns here. So
//! all that a query holds is in one pool block, a [`Run`], which the
//! guard of that call gives back (`doc/design/exceptions.md`), and
//! the frames of this file hold nothing else across it.

use super::{HIVE, Held, absolute, now, status};
use crate::kcore::seh::{DriverCall, DriverFn, Guard};
use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::cm::{
    REG_EXPAND_SZ, REG_MULTI_SZ, REG_NONE, REG_SZ, RTL_QUERY_REGISTRY_ROUTINE,
    RTL_QUERY_REGISTRY_TABLE, RTL_REGISTRY_ABSOLUTE, RTL_REGISTRY_CONTROL, RTL_REGISTRY_DEVICEMAP,
    RTL_REGISTRY_HANDLE, RTL_REGISTRY_OPTIONAL, RTL_REGISTRY_SERVICES, RTL_REGISTRY_USER,
    RTL_REGISTRY_WINDOWS_NT,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_registry::query::{self, Action, Entry, Query, QueryError, Reader, Table, Value};
use nk_registry::{Error, Hive, KeyId};

/// The pool tag of a query's own blocks.
const TAG: u32 = u32::from_le_bytes(*b"CmQt");
/// The pool tag of a string buffer made for the caller, who frees it.
const TAG_STRING: u32 = u32::from_le_bytes(*b"CmQs");

/// The keys `RelativeTo` stands for.
const SERVICES: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";
const CONTROL: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\";
const WINDOWS_NT: &str = "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\";
const DEVICEMAP: &str = "\\Registry\\Machine\\Hardware\\DeviceMap\\";
/// The current user's key: the system's own, there being no other
/// user.
const USER: &str = "\\Registry\\User\\.Default\\";

/// One entry of the caller's table, copied.
struct Row {
    /// `QueryRoutine`, or null.
    routine: DriverFn<RTL_QUERY_REGISTRY_ROUTINE>,
    flags: u32,
    name: Option<Vec<u16>>,
    /// `EntryContext`, preserving pointer provenance.
    context: *mut c_void,
    default_type: u32,
    default_data: Vec<u8>,
}

/// The caller's table, copied up to the entry that ends it.
struct Rows(Vec<Row>);

impl Table for Rows {
    fn entry(&self, index: usize) -> Option<Entry<'_>> {
        self.0.get(index).map(|row| Entry {
            routine: row.routine.is_some(),
            flags: row.flags,
            name: row.name.as_deref(),
            default_type: row.default_type,
            default_data: &row.default_data,
        })
    }
}

/// How many units the string at `text` has before its terminator.
///
/// # Safety
/// `text` points to 16-bit units that end with a zero.
pub(super) unsafe fn wide_len(text: *const u16) -> usize {
    let mut len = 0;
    // SAFETY: per the contract, every unit up to the zero is readable.
    while unsafe { text.wrapping_add(len).read_unaligned() } != 0 {
        len += 1;
    }
    len
}

/// How many units the strings at `text` have, one after another, up to
/// and with the empty string that ends them.
///
/// # Safety
/// `text` points to terminated strings, the last of them empty.
pub(super) unsafe fn wide_list_len(text: *const u16) -> usize {
    let mut at = 0;
    loop {
        // SAFETY: per the contract, another string starts here.
        let len = unsafe { wide_len(text.wrapping_add(at)) };
        at += len + 1;
        if len == 0 {
            return at;
        }
    }
}

/// A copy of `len` units at `text`; `None` without memory for it.
///
/// # Safety
/// `text` is readable for `len` units.
unsafe fn units(text: *const u16, len: usize) -> Option<Vec<u16>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(len).ok()?;
    // SAFETY: per the contract.
    copy.extend((0..len).map(|i| unsafe { text.wrapping_add(i).read_unaligned() }));
    Some(copy)
}

/// The default data of an entry whose default has the type `kind`. A
/// string's length may be left for the kernel to measure, as Microsoft
/// documents; the data are copied now, not when a value turns out to
/// be missing. `None` without memory.
///
/// # Safety
/// `data` is null or readable for `length` bytes, or, where `length`
/// is zero and `kind` a string's, a string of that kind.
unsafe fn default_data(kind: u32, data: *const u8, length: u32) -> Option<Vec<u8>> {
    const REG_DWORD: u32 = 4;
    const REG_DWORD_BIG_ENDIAN: u32 = 5;
    const REG_QWORD: u32 = 11;
    if data.is_null() || kind == REG_NONE {
        return Some(Vec::new());
    }
    let length = match (length, kind) {
        // SAFETY: `data` is a NUL-terminated UTF-16 string supplied by the caller.
        (0, REG_SZ | REG_EXPAND_SZ) => 2 * (unsafe { wide_len(data.cast()) } + 1),
        // SAFETY: `data` is a double-NUL-terminated UTF-16 string list supplied by the caller.
        (0, REG_MULTI_SZ) => 2 * unsafe { wide_list_len(data.cast()) },
        (0, REG_DWORD | REG_DWORD_BIG_ENDIAN) => 4,
        (n, REG_DWORD | REG_DWORD_BIG_ENDIAN) => (n as usize).min(4),
        (0, REG_QWORD) => 8,
        (n, REG_QWORD) => (n as usize).min(8),
        (length, _) => length as usize,
    };
    // SAFETY: `data` is readable for `length` bytes as validated above.
    unsafe { crate::security::copied(data, length) }
}

/// The caller's table, up to the entry that ends it. `None` without
/// memory.
///
/// # Safety
/// `table` points to entries, the last with neither routine nor name;
/// each name is a terminated string and each default what
/// [`default_data`] takes.
unsafe fn rows(table: *const RTL_QUERY_REGISTRY_TABLE) -> Option<Vec<Row>> {
    if table.is_null() {
        return None;
    }
    let mut rows = Vec::new();
    for index in 0.. {
        // SAFETY: per the contract, no entry before this one ended the table.
        let entry = unsafe { table.wrapping_add(index).read_unaligned() };
        let (routine, flags, name, context, default_type, data, length) = (
            entry.QueryRoutine,
            entry.Flags,
            entry.Name,
            entry.EntryContext,
            entry.DefaultType,
            entry.DefaultData,
            entry.DefaultLength,
        );
        if !routine.is_some() && name.is_null() {
            break;
        }
        // Only read `DefaultData` / `DefaultLength` on rows that can actually
        // fall back to a default value (`Name != NULL`, neither `SUBKEY` nor
        // `REQUIRED` set, and `DefaultType & 0xFF != REG_NONE`). Windows
        // drivers routinely leave default fields uninitialized on `SUBKEY`,
        // `REQUIRED`, and unnamed enumeration/`NOVALUE` rows; clear the low
        // byte of `default_type` on those rows (preserving the upper
        // `TYPECHECK` byte) so `nk_registry::query::take` never mistakes an existing
        // 0-byte value for a default fallback.
        let name = if name.is_null() {
            None
        } else {
            // SAFETY: `name` is a NUL-terminated UTF-16 string in the caller's table.
            let n = unsafe { wide_len(name) };
            // SAFETY: `name` is readable for `n` UTF-16 units measured above.
            Some(unsafe { units(name, n) }?)
        };
        let uses_default = name.is_some()
            && (flags & (nk_registry::query::SUBKEY | nk_registry::query::REQUIRED)) == 0
            && (default_type & 0xFF) != REG_NONE;
        let (default_type, default_data) = if uses_default {
            (
                default_type,
                // SAFETY: `data`/`length` describe this row's readable default payload.
                unsafe { default_data(default_type & 0xFF, data.cast(), length) }?,
            )
        } else {
            (default_type & !0xFF, Vec::new())
        };
        rows.try_reserve(1).ok()?;
        rows.push(Row {
            routine,
            flags,
            name,
            context,
            default_type,
            default_data,
        });
    }
    Some(rows)
}

/// A copy of `items`.
fn copy<T: Copy>(items: &[T]) -> Result<Vec<T>, NTSTATUS> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(items.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    copy.extend_from_slice(items);
    Ok(copy)
}

/// The registry as a query reads it: the key the call names, and its
/// subkeys by path. Each read takes the registry's lock and hands back
/// copies, so that nothing is locked while a routine runs.
struct Registry(KeyId);

impl Registry {
    fn key(&self, hive: &Hive, subkey: Option<&[u16]>) -> Result<KeyId, Error> {
        hive.open(self.0, subkey.unwrap_or(&[]))
    }
}

impl Reader for Registry {
    fn has_key(&mut self, subkey: &[u16]) -> Result<bool, i32> {
        match self.key(&HIVE.read(), Some(subkey)) {
            Ok(_) => Ok(true),
            Err(Error::NotFound) => Ok(false),
            Err(error) => Err(status(error)),
        }
    }

    fn value(&mut self, subkey: Option<&[u16]>, name: &[u16]) -> Result<Option<Value>, i32> {
        let hive = HIVE.read();
        let key = self.key(&hive, subkey).map_err(status)?;
        match hive.value(key, name) {
            Ok((_, kind, data)) => Ok(Some((kind, copy(data)?))),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(status(error)),
        }
    }

    fn value_at(
        &mut self,
        subkey: Option<&[u16]>,
        index: usize,
    ) -> Result<Option<(Vec<u16>, Value)>, i32> {
        let hive = HIVE.read();
        let key = self.key(&hive, subkey).map_err(status)?;
        match hive.value_at(key, index).map_err(status)? {
            Some((name, kind, data)) => Ok(Some((copy(name)?, (kind, copy(data)?)))),
            None => Ok(None),
        }
    }
}

/// Everything a query holds while a routine of the driver's runs.
struct RunState {
    /// The key the call names, counted as open: it stays the key it
    /// is, whatever the routine does to it.
    key: KeyId,
    rows: Rows,
    query: Query,
    /// The block the routine being called was lent its value in.
    lent: *mut u8,
}

impl RunState {
    fn free_lent(&mut self) {
        let lent = core::mem::replace(&mut self.lent, core::ptr::null_mut());
        if !lent.is_null()
            // SAFETY: pool block is uniquely owned and no longer referenced.
            && let Err(error) = unsafe { pool::free(lent) }
        {
            crate::debug::bugcheck(format_args!("a query routine's value: {error:?}"));
        }
    }
}

impl Drop for RunState {
    fn drop(&mut self) {
        self.free_lent();
        HIVE.lock().closed(self.key);
    }
}

/// Interior-mutable wrapper over [`RunState`] owned by [`crate::kcore::seh::drop_on_unwind`].
struct Run(core::cell::RefCell<RunState>);

/// A query routine's arguments.
struct RoutineCall {
    routine: DriverFn<RTL_QUERY_REGISTRY_ROUTINE>,
    name: *mut u16,
    kind: u32,
    data: *mut c_void,
    length: u32,
    context: *mut c_void,
    entry_context: *mut c_void,
}

/// A pool block for a routine to be lent a value in: the data, two
/// zero bytes (a string stored without its terminator is terminated
/// all the same), then the name and its terminator. Returns the block,
/// which is where the data are, and where the name is. The routine is
/// given the kernel's copies, never the registry's own memory.
fn lend(name: &[u16], data: &[u8]) -> Option<(*mut u8, *mut u16)> {
    let name_at = (data.len() + 2).next_multiple_of(2);
    let size = name_at + 2 * (name.len() + 1);
    let block = pool::alloc_zeroed(size, TAG);
    if block.is_null() {
        return None;
    }
    // SAFETY: a fresh block of `size` bytes holds `data`.
    unsafe { block.copy_from_nonoverlapping(data.as_ptr(), data.len()) };
    let text = block.wrapping_add(name_at).cast::<u16>();
    // SAFETY: `text` sits at aligned offset `name_at` inside the same fresh block.
    unsafe { text.copy_from_nonoverlapping(name.as_ptr(), name.len()) };
    Some((block, text))
}

/// Store a string in the counted string that is `slot` such structures
/// past `target`: in its buffer if it has one, which must have room
/// for the terminator too, or in a new one from the pool, which the
/// caller frees. Without that room, or for a string longer than a
/// counted string counts, nothing is stored
/// (`STATUS_BUFFER_TOO_SMALL`, which does not end the query).
///
/// # Safety
/// `target` points to at least `slot + 1` counted strings, each
/// without a buffer or with one of its `MaximumLength` bytes.
unsafe fn store_string(target: *mut c_void, slot: usize, text: &[u8]) -> Result<(), NTSTATUS> {
    if target.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let chars = query::string_to_store(text);
    let room = chars.len() + 2;
    let string_base = target
        .cast::<UNICODE_STRING>()
        .wrapping_add(slot)
        .cast::<u8>();
    let buf_ptr = string_base
        .wrapping_add(core::mem::offset_of!(UNICODE_STRING, Buffer))
        .cast::<*mut u16>();
    let max_ptr = string_base
        .wrapping_add(core::mem::offset_of!(UNICODE_STRING, MaximumLength))
        .cast::<u16>();
    let len_ptr = string_base
        .wrapping_add(core::mem::offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller supplied a readable `UNICODE_STRING` at slot `slot`.
    let mut buffer = unsafe { buf_ptr.read_unaligned() }.cast::<u8>();
    if buffer.is_null() {
        // A counted string counts in 16 bits.
        let Ok(maximum) = u16::try_from(room) else {
            return Err(STATUS_BUFFER_TOO_SMALL);
        };
        buffer = pool::alloc(room, TAG_STRING);
        if buffer.is_null() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        // SAFETY: caller supplied a writable `UNICODE_STRING.Buffer` field.
        unsafe { buf_ptr.write_unaligned(buffer.cast()) };
        // SAFETY: caller supplied a writable `UNICODE_STRING.MaximumLength` field.
        unsafe { max_ptr.write_unaligned(maximum) };
    } else {
        // SAFETY: caller supplied a readable `UNICODE_STRING.MaximumLength` field.
        let maximum = usize::from(unsafe { max_ptr.read_unaligned() });
        if maximum < room {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
    }
    for (i, &byte) in chars.iter().chain(&[0, 0]).enumerate() {
        // SAFETY: `buffer` has at least `room` writable bytes.
        unsafe { buffer.wrapping_add(i).write(byte) };
    }
    let chars_len = u16::try_from(chars.len()).map_err(|_| STATUS_BUFFER_OVERFLOW)?;
    // SAFETY: caller supplied a writable `UNICODE_STRING.Length` field.
    unsafe { len_ptr.write_unaligned(chars_len) };
    Ok(())
}

/// Store data of more than four bytes in the buffer at `target`, whose
/// first 32 bits say how large it is and whether the data are to be
/// preceded by their length and type (`query::buffer_data_offset`). A
/// buffer too small is left as it is (`STATUS_BUFFER_TOO_SMALL`, which
/// does not end the query).
///
/// # Safety
/// `target` points to a buffer of the size its first 32 bits give,
/// negated or not.
unsafe fn store_buffer(target: *mut c_void, kind: u32, data: &[u8]) -> Result<(), NTSTATUS> {
    if target.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let buffer = target.cast::<u8>();
    // SAFETY: caller supplied a readable buffer prefixed by a 32-bit declared length.
    let declared = unsafe { buffer.cast::<i32>().read_unaligned() };
    let Some(offset) = query::buffer_data_offset(declared, data.len()) else {
        return Err(STATUS_BUFFER_TOO_SMALL);
    };
    if offset != 0 {
        let data_len = u32::try_from(data.len()).map_err(|_| STATUS_BUFFER_OVERFLOW)?;
        // SAFETY: declared size fits the 8-byte header + payload.
        unsafe { buffer.cast::<u32>().write_unaligned(data_len) };
        // SAFETY: declared size fits the type word at +4.
        unsafe { buffer.wrapping_add(4).cast::<u32>().write_unaligned(kind) };
    }
    for (i, &byte) in data.iter().enumerate() {
        // SAFETY: `offset + data.len()` fits inside the caller's declared buffer.
        unsafe { buffer.wrapping_add(offset + i).write(byte) };
    }
    Ok(())
}

/// What is left to do for an action once the query's own memory is no
/// longer needed for it.
enum Rest {
    /// Nothing: it was done, and went so.
    Done(Result<(), NTSTATUS>),
    /// Call the routine.
    Call(RoutineCall),
}

/// Do `action`, but for calling a routine, which is left to the
/// caller.
///
/// # Safety
/// `rows` is the caller's table, whose entries point where the
/// caller's table said: what an entry that stores directly points to
/// is what Microsoft documents for the value's type.
unsafe fn act(
    key: KeyId,
    rows: &Rows,
    lent: &mut *mut u8,
    context: *mut c_void,
    action: Action<'_>,
) -> Rest {
    let target = |entry: usize| rows.0[entry].context;
    Rest::Done(match action {
        Action::Call {
            entry,
            name,
            kind,
            data,
        } => {
            let (routine, entry_context) = (rows.0[entry].routine, target(entry));
            // The call that carries no value carries no pointers.
            let (block, name) = match name.map(|name| lend(name, data)) {
                Some(Some(lent)) => lent,
                Some(None) => return Rest::Done(Err(STATUS_INSUFFICIENT_RESOURCES)),
                None => (core::ptr::null_mut(), core::ptr::null_mut()),
            };
            *lent = block;
            return Rest::Call(RoutineCall {
                routine,
                name,
                kind,
                data: block.cast(),
                length: u32::try_from(data.len()).unwrap_or(u32::MAX),
                context,
                entry_context,
            });
        }
        Action::StoreString { entry, slot, text } => {
            // SAFETY: per caller contract.
            unsafe { store_string(target(entry), slot, text) }
        }
        Action::StoreSmall { entry, data } => {
            let to = target(entry).cast::<u8>();
            if to.is_null() {
                return Rest::Done(Err(STATUS_INVALID_PARAMETER));
            }
            for (i, &byte) in data.iter().enumerate() {
                // SAFETY: per caller contract, `to` has room for `data.len()` bytes.
                unsafe { to.wrapping_add(i).write(byte) };
            }
            Ok(())
        }
        Action::StoreBuffer { entry, kind, data } => {
            // SAFETY: per caller contract.
            unsafe { store_buffer(target(entry), kind, data) }
        }
        Action::Delete { subkey, name } => {
            let now = now();
            let mut hive = HIVE.lock();
            let deleted = hive
                .open(key, subkey.unwrap_or(&[]))
                .and_then(|key| {
                    hive.delete_value(key, name)?;
                    hive.set_last_write(key, now)?;
                    Ok(key)
                })
                .map_err(status);
            let met = deleted
                .ok()
                .map(|k| super::notify::changed(&hive, k, nk_registry::notify::CHANGE_LAST_SET));
            if deleted.is_ok() {
                hive.bump_write_seq();
            }
            drop(hive);
            if let Ok(key) = deleted {
                super::hive::mark_dirty(key);
            }
            if let Some(met) = met {
                met.tell();
            }
            deleted.map(|_| ())
        }
    })
}

/// Work through the table of `run`.
///
/// # Safety
/// `run`'s rows are a table as [`act`] takes it, their routines may be called
/// now, and `run` is owned by an enclosing `seh::drop_on_unwind`.
unsafe fn work(run: &Run, context: *mut c_void) -> NTSTATUS {
    let mut done = Ok(());
    loop {
        let rest = {
            // The `RefMut` borrow ends with this block, before any routine is
            // called, so no guard or borrow is live across `call.routine.call`.
            let state = &mut *run.0.borrow_mut();
            let mut registry = Registry(state.key);
            let next = state.query.next(&state.rows, &mut registry, done);
            match next {
                // SAFETY: per the contract.
                Ok(Some(action)) => unsafe {
                    act(state.key, &state.rows, &mut state.lent, context, action)
                },
                Ok(None) => return STATUS_SUCCESS,
                Err(QueryError::InvalidParameter) => return STATUS_INVALID_PARAMETER,
                Err(QueryError::NotFound) => return STATUS_OBJECT_NAME_NOT_FOUND,
                Err(QueryError::TypeMismatch) => return STATUS_OBJECT_TYPE_MISMATCH,
                Err(QueryError::NoMemory) => return STATUS_INSUFFICIENT_RESOURCES,
                Err(QueryError::Failed(status)) => return status,
            }
        };
        done = match rest {
            Rest::Done(result) => result,
            Rest::Call(call) => {
                // SAFETY: per the contract, the routine may be called with its
                // six arguments. If the call is unwound the enclosing
                // `drop_on_unwind` drops `Run` (freeing `lent` and closing `key`).
                let status = unsafe {
                    call.routine
                        .call(
                            (
                                call.name,
                                call.kind,
                                call.data,
                                call.length,
                                call.context,
                                call.entry_context,
                            ),
                            &Guard::Nothing,
                        )
                        .unwrap_or(STATUS_SUCCESS)
                };
                run.0.borrow_mut().free_lent();
                if nt_success(status) {
                    Ok(())
                } else {
                    Err(status)
                }
            }
        };
    }
}

/// Whether `relative_to` says the path is a key handle
/// (`RTL_REGISTRY_HANDLE`).
pub(super) fn by_handle(relative_to: u32) -> bool {
    relative_to & RTL_REGISTRY_HANDLE != 0
}

/// The key `relative_to` and `path` start at and the path from there,
/// for every routine that takes the pair (the query tables,
/// `RtlWriteRegistryValue` and its kin): the key the handle names, or
/// the key a path from the namespace's root starts at, which is the
/// path itself after what `relative_to` stands for.
///
/// # Safety
/// `path` is a key handle if `relative_to` says so, and else null or a
/// terminated string.
pub(super) unsafe fn relative(
    relative_to: u32,
    path: *const u16,
) -> Result<(Held, Vec<u16>), NTSTATUS> {
    // A key that is called optional is opened like any other.
    let relative_to = relative_to & !RTL_REGISTRY_OPTIONAL;
    if by_handle(relative_to) {
        // SAFETY: `Rtl*RegistryValue*` is a kernel-mode DDI.
        let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
        return Ok((
            super::key_of::<crate::object::handle::NoAccess>(
                &rq,
                nk_ntabi::ob::Handle::from_raw(path.cast_mut().cast()),
            )?,
            Vec::new(),
        ));
    }
    let prefix = match relative_to {
        RTL_REGISTRY_ABSOLUTE => "",
        RTL_REGISTRY_SERVICES => SERVICES,
        RTL_REGISTRY_CONTROL => CONTROL,
        RTL_REGISTRY_WINDOWS_NT => WINDOWS_NT,
        RTL_REGISTRY_DEVICEMAP => DEVICEMAP,
        RTL_REGISTRY_USER => USER,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    let mut full = crate::rt::try_vec_with_capacity::<u16>(prefix.len())?;
    full.extend(prefix.encode_utf16());
    if !path.is_null() {
        // SAFETY: caller supplied a NUL-terminated UTF-16 registry path.
        let n = unsafe { wide_len(path) };
        // SAFETY: `path` is readable for `n` UTF-16 units measured above.
        let path = unsafe { units(path, n) }.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        crate::rt::try_extend_from_slice(&mut full, &path)?;
    }
    absolute(&full)
}

/// A copy of the terminated string at `text`; empty for null. `None`
/// without memory.
///
/// # Safety
/// `text` is null or points to 16-bit units that end with a zero.
pub(super) unsafe fn terminated(text: *const u16) -> Option<Vec<u16>> {
    if text.is_null() {
        return Some(Vec::new());
    }
    // SAFETY: caller supplied a NUL-terminated UTF-16 string.
    let n = unsafe { wide_len(text) };
    // SAFETY: `text` is readable for `n` UTF-16 units measured above.
    unsafe { units(text, n) }
}

/// The key a query is about, counted as open (`Hive::opened`).
///
/// # Safety
/// `path` is a key handle if `relative_to` says so, and else null or a
/// terminated string.
unsafe fn top_key(relative_to: u32, path: *const u16) -> Result<KeyId, NTSTATUS> {
    // SAFETY: per the contract.
    let (start, rest) = unsafe { relative(relative_to, path) }?;
    // The key the path starts at is held until the key it leads to has
    // been counted, and let go of after the lock.
    let mut hive = HIVE.lock();
    let key = hive.open(start.key(), &rest).map_err(status)?;
    hive.opened(key);
    Ok(key)
}

/// Both exports.
///
/// # Safety
/// As [`RtlQueryRegistryValues`].
unsafe fn query_table(
    relative_to: u32,
    path: *const u16,
    table: *const RTL_QUERY_REGISTRY_TABLE,
    context: *mut c_void,
) -> NTSTATUS {
    if table.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let key = match unsafe { top_key(relative_to, path) } {
        Ok(key) => key,
        Err(status) => return status,
    };
    // SAFETY: per the contract.
    let Some(rows) = (unsafe { rows(table) }) else {
        HIVE.lock().closed(key);
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let run = Run(core::cell::RefCell::new(RunState {
        key,
        rows: Rows(rows),
        query: Query::new(),
        lent: core::ptr::null_mut(),
    }));
    let call_work = |run: &Run| {
        // SAFETY: per the contract; `run` is owned by `drop_on_unwind`.
        unsafe { work(run, context) }
    };
    crate::kcore::seh::drop_on_unwind(run, call_work)
}

/// [`RtlQueryRegistryValues`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues):
/// read values of a key as a table of entries asks, handing each to
/// the entry's routine or storing it where the entry points.
///
/// - `RelativeTo` names the key the path starts at: the path itself,
///   the current control set's `Services` or `Control`, Windows NT's
///   `CurrentVersion`, the device map, the system's own user key; or
///   says the path is a key handle. `RTL_REGISTRY_OPTIONAL` changes
///   nothing: a key that is not there fails the call.
/// - A routine is called at the caller's IRQL with copies of the
///   value's name and data, which are the kernel's until it returns.
///   Nothing of the registry is locked meanwhile: the routine may read
///   and change the registry, this key included. An exception it
///   raises passes through to the caller's handlers, and the query
///   leaves nothing behind.
/// - A value stored directly need not be type-checked
///   (`RTL_QUERY_REGISTRY_TYPECHECK`): Windows demands the check for a
///   key in a hive it does not trust, and NK has no such hive.
/// - The environment is not read. The kernel of Windows 10 expands no
///   `REG_EXPAND_SZ`: one asked for without
///   `RTL_QUERY_REGISTRY_NOEXPAND` ends the call with
///   `STATUS_INVALID_PARAMETER`, even given an environment that has
///   the variable it names.
///
/// # Safety
/// `path` is a terminated string, or a key handle if `relative_to`
/// says so; `table` points to entries, the last with neither routine
/// nor name, whose members are what Microsoft documents for their
/// flags.
pub(crate) unsafe extern "C" fn RtlQueryRegistryValues(
    relative_to: u32,
    path: *const u16,
    table: *const RTL_QUERY_REGISTRY_TABLE,
    context: *mut c_void,
    _environment: *const u16,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { query_table(relative_to, path, table, context) }
}

/// [`RtlQueryRegistryValuesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues):
/// [`RtlQueryRegistryValues`] under the name drivers built for Windows
/// 8 and later import. Windows tells the two apart only by how it
/// refuses an entry that stores directly, unchecked, from a hive it
/// does not trust; on NK no hive is such a hive.
///
/// # Safety
/// As [`RtlQueryRegistryValues`].
pub(crate) unsafe extern "C" fn RtlQueryRegistryValuesEx(
    relative_to: u32,
    path: *const u16,
    table: *const RTL_QUERY_REGISTRY_TABLE,
    context: *mut c_void,
    _environment: *const u16,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { query_table(relative_to, path, table, context) }
}
