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

use super::{HIVE, Held, PinnedKey, absolute, commit_hive, now, status};
use crate::foreign::ForeignSliceMut;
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

/// Upper bound on UTF-16 units scanned in a caller-supplied NUL-terminated
/// registry string or multi-string (128 KiB), preventing unbounded scans or
/// byte-length overflow on malformed inputs.
const MAX_WIDE_UNITS: usize = 64 * 1024;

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

/// Copy a nullable NUL-terminated UTF-16 string into an owned `Vec<u16>`
/// (without the trailing NUL). Null yields an empty vector.
///
/// # Safety
/// `text` must be null or point to readable UTF-16 code units terminated by `0`.
pub(super) unsafe fn capture_wide_z(text: *const u16) -> Result<Vec<u16>, NTSTATUS> {
    if text.is_null() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for i in 0..MAX_WIDE_UNITS {
        // SAFETY: caller guarantees `text` is readable up to and including its NUL terminator.
        let unit = unsafe { text.wrapping_add(i).read_unaligned() };
        if unit == 0 {
            return Ok(out);
        }
        out.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        out.push(unit);
    }
    Err(STATUS_NAME_TOO_LONG)
}

/// Capture caller-supplied registry value bytes (`DefaultData` in a query table
/// or `ValueData` in `RtlWriteRegistryValue`).
///
/// When `length == 0` and `kind` is a string type (`REG_SZ`, `REG_EXPAND_SZ`,
/// `REG_MULTI_SZ`), measures the NUL- or double-NUL-terminated UTF-16 payload
/// as documented by Microsoft. When `cap_scalars` is true (`DefaultData` rules),
/// `REG_NONE` returns empty and `REG_DWORD`/`REG_QWORD` clamp to 4/8 bytes.
///
/// # Safety
/// `data` must be null, readable for `length` bytes, or (when `length == 0`)
/// a readable NUL-terminated (`REG_SZ`/`REG_EXPAND_SZ`) or double-NUL-terminated
/// (`REG_MULTI_SZ`) UTF-16 string, or (when `cap_scalars` is true and `length == 0`)
/// a 4-byte (`REG_DWORD`) or 8-byte (`REG_QWORD`) scalar.
pub(super) unsafe fn capture_value_bytes(
    kind: u32,
    data: *const u8,
    length: u32,
    cap_scalars: bool,
) -> Result<Vec<u8>, NTSTATUS> {
    const REG_DWORD: u32 = 4;
    const REG_DWORD_BIG_ENDIAN: u32 = 5;
    const REG_QWORD: u32 = 11;
    if data.is_null() || (cap_scalars && kind == REG_NONE) {
        return Ok(Vec::new());
    }
    let byte_len = match (length, kind) {
        (0, REG_SZ | REG_EXPAND_SZ) => {
            let mut units = 0usize;
            loop {
                if units >= MAX_WIDE_UNITS {
                    return Err(STATUS_NAME_TOO_LONG);
                }
                // SAFETY: caller guarantees `data` is a NUL-terminated UTF-16 string.
                let u = unsafe { data.cast::<u16>().wrapping_add(units).read_unaligned() };
                units += 1;
                if u == 0 {
                    break;
                }
            }
            units.checked_mul(2).ok_or(STATUS_NAME_TOO_LONG)?
        }
        (0, REG_MULTI_SZ) => {
            let mut units = 0usize;
            loop {
                let mut part = 0usize;
                loop {
                    if units + part >= MAX_WIDE_UNITS {
                        return Err(STATUS_NAME_TOO_LONG);
                    }
                    // SAFETY: caller guarantees `data` is a double-NUL-terminated UTF-16 list.
                    let u = unsafe {
                        data.cast::<u16>()
                            .wrapping_add(units + part)
                            .read_unaligned()
                    };
                    part += 1;
                    if u == 0 {
                        break;
                    }
                }
                units += part;
                if part == 1 {
                    break;
                }
            }
            units.checked_mul(2).ok_or(STATUS_NAME_TOO_LONG)?
        }
        (0, REG_DWORD | REG_DWORD_BIG_ENDIAN) if cap_scalars => 4,
        (n, REG_DWORD | REG_DWORD_BIG_ENDIAN) if cap_scalars => (n as usize).min(4),
        (0, REG_QWORD) if cap_scalars => 8,
        (n, REG_QWORD) if cap_scalars => (n as usize).min(8),
        (0, _) => return Ok(Vec::new()),
        (n, _) => n as usize,
    };
    // SAFETY: `data` is readable for `byte_len` bytes as established above.
    let Some(view) = (unsafe { crate::foreign::ForeignSlice::from_raw(data, byte_len) }) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    view.try_to_vec().ok_or(STATUS_INSUFFICIENT_RESOURCES)
}

/// Validated query table and caller context captured once at the
/// `RtlQueryRegistryValues{,Ex}` `extern "C"` boundary.
///
/// # Invariants
/// - Every [`Row`] in `rows` was captured from the caller's
///   `RTL_QUERY_REGISTRY_TABLE`:
///   - Non-null `routine` pointers are callable `RTL_QUERY_REGISTRY_ROUTINE`s
///     accepting `self.context` and `row.context`.
///   - For `DIRECT` rows with no routine, `row.context` points to the
///     caller-owned output target documented by Microsoft for the value type
///     (`UNICODE_STRING` array, small scalar buffer, or length-prefixed buffer).
struct CapturedQuery {
    rows: Rows,
    context: *mut c_void,
}

impl CapturedQuery {
    /// Capture the caller's `RTL_QUERY_REGISTRY_TABLE` up to its terminating
    /// entry (where both `QueryRoutine` and `Name` are null).
    ///
    /// # Safety
    /// `table` must be null or point to readable `RTL_QUERY_REGISTRY_TABLE`
    /// entries terminated by a row with null `QueryRoutine` and null `Name`;
    /// each row's `Name`, `DefaultData`, `QueryRoutine`, and `EntryContext`
    /// must uphold the `RtlQueryRegistryValues` contract.
    unsafe fn capture(
        table: *const RTL_QUERY_REGISTRY_TABLE,
        context: *mut c_void,
    ) -> Result<Self, NTSTATUS> {
        if table.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut rows = Vec::new();
        for index in 0.. {
            // SAFETY: caller guarantees `table` is readable until its terminating row.
            let entry = unsafe { table.wrapping_add(index).read_unaligned() };
            let (routine, flags, name, entry_context, default_type, data, length) = (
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
            // `TYPECHECK` byte) so `nk_registry::query::take` never mistakes an
            // existing 0-byte value for a default fallback.
            let name = if name.is_null() {
                None
            } else {
                // SAFETY: `name` is a non-null NUL-terminated UTF-16 string in `table`.
                Some(unsafe { capture_wide_z(name) }?)
            };
            let uses_default = name.is_some()
                && (flags & (nk_registry::query::SUBKEY | nk_registry::query::REQUIRED)) == 0
                && (default_type & 0xFF) != REG_NONE;
            let (default_type, default_data) = if uses_default {
                (
                    default_type,
                    // SAFETY: `data`/`length` describe this row's readable default payload.
                    unsafe { capture_value_bytes(default_type & 0xFF, data.cast(), length, true) }?,
                )
            } else {
                (default_type & !0xFF, Vec::new())
            };
            rows.try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            rows.push(Row {
                routine,
                flags,
                name,
                context: entry_context,
                default_type,
                default_data,
            });
        }
        Ok(Self {
            rows: Rows(rows),
            context,
        })
    }

    /// Store a string in the `UNICODE_STRING` at `slot` past `row.context`.
    fn store_string(&self, entry: usize, slot: usize, text: &[u8]) -> Result<(), NTSTATUS> {
        let target = self.rows.0[entry].context;
        if target.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let chars = query::string_to_store(text);
        let room = chars.len().checked_add(2).ok_or(STATUS_BUFFER_TOO_SMALL)?;
        let chars_len = u16::try_from(chars.len()).map_err(|_| STATUS_BUFFER_OVERFLOW)?;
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
        // SAFETY: per `CapturedQuery` invariants, `target[slot]` is a caller-owned `UNICODE_STRING`.
        let existing = unsafe { buf_ptr.read_unaligned() }.cast::<u8>();
        if existing.is_null() {
            let Ok(maximum) = u16::try_from(room) else {
                return Err(STATUS_BUFFER_TOO_SMALL);
            };
            let mut owned = pool::PoolBlock::try_alloc(room, TAG_STRING)?;
            // SAFETY: `owned` is a freshly allocated writable block of `room` bytes.
            let Some(mut dst) = (unsafe { ForeignSliceMut::from_raw(owned.as_mut_ptr(), room) })
            else {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            };
            dst.copy_from_at(0, chars);
            dst.copy_from_at(chars.len(), &[0, 0]);
            let raw = owned.into_raw();
            // SAFETY: per `CapturedQuery` invariants, `target[slot]` is a writable `UNICODE_STRING`.
            unsafe {
                string_base
                    .cast::<UNICODE_STRING>()
                    .write_unaligned(UNICODE_STRING {
                        Length: chars_len,
                        MaximumLength: maximum,
                        Buffer: raw.cast(),
                    });
            }
        } else {
            // SAFETY: per `CapturedQuery` invariants, `MaximumLength` is readable.
            let maximum = usize::from(unsafe { max_ptr.read_unaligned() });
            if maximum < room {
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            // SAFETY: caller's `UNICODE_STRING.Buffer` has at least `maximum >= room` writable bytes.
            let Some(mut dst) = (unsafe { ForeignSliceMut::from_raw(existing, room) }) else {
                return Err(STATUS_INVALID_PARAMETER);
            };
            dst.copy_from_at(0, chars);
            dst.copy_from_at(chars.len(), &[0, 0]);
            // SAFETY: per `CapturedQuery` invariants, `Length` is writable.
            unsafe { len_ptr.write_unaligned(chars_len) };
        }
        Ok(())
    }

    /// Store small scalar data directly at `row.context`.
    fn store_small(&self, entry: usize, data: &[u8]) -> Result<(), NTSTATUS> {
        let to = self.rows.0[entry].context.cast::<u8>();
        if to.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // SAFETY: per `CapturedQuery` invariants, `to` is writable for `data.len()` bytes.
        let Some(mut dst) = (unsafe { ForeignSliceMut::from_raw(to, data.len()) }) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        dst.copy_from_at(0, data);
        Ok(())
    }

    /// Store data of more than four bytes in the length-prefixed buffer at `row.context`.
    fn store_buffer(&self, entry: usize, kind: u32, data: &[u8]) -> Result<(), NTSTATUS> {
        let target = self.rows.0[entry].context;
        if target.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let buffer = target.cast::<u8>();
        // SAFETY: per `CapturedQuery` invariants, `target` begins with a 32-bit declared length.
        let declared = unsafe { buffer.cast::<i32>().read_unaligned() };
        let Some(offset) = query::buffer_data_offset(declared, data.len()) else {
            return Err(STATUS_BUFFER_TOO_SMALL);
        };
        let total = offset
            .checked_add(data.len())
            .ok_or(STATUS_BUFFER_OVERFLOW)?;
        // SAFETY: declared buffer size covers `offset + data.len()` writable bytes.
        let Some(mut dst) = (unsafe { ForeignSliceMut::from_raw(buffer, total) }) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if offset != 0 {
            let data_len = u32::try_from(data.len()).map_err(|_| STATUS_BUFFER_OVERFLOW)?;
            dst.copy_from_at(0, &data_len.to_le_bytes());
            dst.copy_from_at(4, &kind.to_le_bytes());
        }
        dst.copy_from_at(offset, data);
        Ok(())
    }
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
    /// The key the call names, pinned via [`PinnedKey`] so it stays valid
    /// whatever the routine does to it and unpins cleanly on normal return or
    /// SEH unwind.
    key: PinnedKey,
    captured: CapturedQuery,
    query: Query,
    /// The block the routine being called was lent its value in.
    lent: Option<pool::PoolBlock>,
}

impl RunState {
    fn free_lent(&mut self) {
        drop(self.lent.take());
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
fn lend(name: &[u16], data: &[u8]) -> Option<(pool::PoolBlock, *mut u16)> {
    let name_at = data.len().checked_add(2)?.checked_next_multiple_of(2)?;
    let name_bytes = name.len().checked_add(1)?.checked_mul(2)?;
    let size = name_at.checked_add(name_bytes)?;
    let mut block = pool::PoolBlock::try_alloc_zeroed(size, TAG).ok()?;
    let raw = block.as_mut_ptr();
    // SAFETY: `block` is a freshly allocated zeroed block of `size` writable bytes.
    let mut dst = unsafe { ForeignSliceMut::from_raw(raw, size) }?;
    dst.copy_from_at(0, data);
    for (i, &u) in name.iter().enumerate() {
        dst.copy_from_at(name_at + i * 2, &u.to_le_bytes());
    }
    let text = raw.wrapping_add(name_at).cast::<u16>();
    Some((block, text))
}

/// What is left to do for an action once the query's own memory is no
/// longer needed for it.
enum Rest {
    /// Nothing: it was done, and went so.
    Done(Result<(), NTSTATUS>),
    /// Call the routine.
    Call(RoutineCall),
}

/// Do `action`, but for calling a routine, which is left to the caller.
fn act(
    key: KeyId,
    captured: &CapturedQuery,
    lent: &mut Option<pool::PoolBlock>,
    action: Action<'_>,
) -> Rest {
    Rest::Done(match action {
        Action::Call {
            entry,
            name,
            kind,
            data,
        } => {
            let row = &captured.rows.0[entry];
            // The call that carries no value carries no pointers.
            let (block, name) = match name.map(|name| lend(name, data)) {
                Some(Some((blk, text))) => (Some(blk), text),
                Some(None) => return Rest::Done(Err(STATUS_INSUFFICIENT_RESOURCES)),
                None => (None, core::ptr::null_mut()),
            };
            let data_ptr = block
                .as_ref()
                .map_or(core::ptr::null_mut(), |b| b.as_ptr().cast_mut().cast());
            *lent = block;
            return Rest::Call(RoutineCall {
                routine: row.routine,
                name,
                kind,
                data: data_ptr,
                length: u32::try_from(data.len()).unwrap_or(u32::MAX),
                context: captured.context,
                entry_context: row.context,
            });
        }
        Action::StoreString { entry, slot, text } => captured.store_string(entry, slot, text),
        Action::StoreSmall { entry, data } => captured.store_small(entry, data),
        Action::StoreBuffer { entry, kind, data } => captured.store_buffer(entry, kind, data),
        Action::Delete { subkey, name } => {
            let stamp = now();
            commit_hive(|hive| {
                let target = hive.open(key, subkey.unwrap_or(&[])).map_err(status)?;
                hive.delete_value(target, name).map_err(status)?;
                hive.set_last_write(target, stamp).map_err(status)?;
                Ok(((), target, nk_registry::notify::CHANGE_LAST_SET))
            })
        }
    })
}

/// Work through the table of `run`, which is owned by an enclosing
/// `seh::drop_on_unwind`.
fn work(run: &Run) -> NTSTATUS {
    let mut done = Ok(());
    loop {
        let rest = {
            // The `RefMut` borrow ends with this block, before any routine is
            // called, so no guard or borrow is live across `call.routine.call`.
            let state = &mut *run.0.borrow_mut();
            let key_id = state.key.id();
            let mut registry = Registry(key_id);
            let next = state.query.next(&state.captured.rows, &mut registry, done);
            match next {
                Ok(Some(action)) => act(key_id, &state.captured, &mut state.lent, action),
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
                // SAFETY: per `CapturedQuery` invariants, `call.routine` is a valid
                // driver query routine callable with these six arguments; the
                // enclosing `drop_on_unwind` drops `Run` (freeing `lent` and
                // unpinning `key`) if the routine raises an SEH exception.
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

/// Caller's `(RelativeTo, Path)` pair captured once at an `extern "C"` DDI
/// boundary so all downstream key lookup and creation logic is safe Rust.
pub(super) enum RelativeTarget {
    Handle(nk_ntabi::ob::Handle),
    Path(Vec<u16>),
}

impl RelativeTarget {
    /// Capture `(relative_to, path)` from a kernel-mode `Rtl*Registry*` DDI call.
    ///
    /// # Safety
    /// If `RTL_REGISTRY_HANDLE` is set in `relative_to`, `path` is a key handle
    /// value; otherwise `path` must be null or a readable NUL-terminated UTF-16
    /// string.
    pub(super) unsafe fn capture(relative_to: u32, path: *const u16) -> Result<Self, NTSTATUS> {
        // A key that is called optional is opened like any other.
        let relative_to = relative_to & !RTL_REGISTRY_OPTIONAL;
        if by_handle(relative_to) {
            return Ok(Self::Handle(nk_ntabi::ob::Handle::from_raw(
                path.cast_mut().cast(),
            )));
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
            // SAFETY: caller guarantees `path` is a NUL-terminated UTF-16 registry path.
            let tail = unsafe { capture_wide_z(path) }?;
            crate::rt::try_extend_from_slice(&mut full, &tail)?;
        }
        Ok(Self::Path(full))
    }

    /// Whether this target names an already-open key handle.
    pub(super) fn is_handle(&self) -> bool {
        matches!(self, Self::Handle(_))
    }

    /// Resolve this target into its starting [`Held`] key object and remaining
    /// relative path below it.
    pub(super) fn resolve(self) -> Result<(Held, Vec<u16>), NTSTATUS> {
        match self {
            Self::Handle(h) => {
                // SAFETY: `Rtl*Registry*` are kernel-mode DDIs.
                let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
                Ok((
                    super::key_of::<crate::object::handle::NoAccess>(&rq, h)?,
                    Vec::new(),
                ))
            }
            Self::Path(full) => absolute(&full),
        }
    }
}

/// Resolve `target` and open its top key, pinned via [`PinnedKey`].
fn top_key(target: RelativeTarget) -> Result<PinnedKey, NTSTATUS> {
    let (start, rest) = target.resolve()?;
    // `start` stays held until `PinnedKey::open` pins the resolved key, then
    // drops after `HIVE` is unlocked.
    PinnedKey::open(start.key(), &rest)
}

/// Run a captured query against `key` inside `seh::drop_on_unwind`.
fn run_query(key: PinnedKey, captured: CapturedQuery) -> NTSTATUS {
    let run = Run(core::cell::RefCell::new(RunState {
        key,
        captured,
        query: Query::new(),
        lent: None,
    }));
    crate::kcore::seh::drop_on_unwind(run, work)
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
    if table.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller upholds `RtlQueryRegistryValues` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st,
    };
    let key = match top_key(target) {
        Ok(key) => key,
        Err(st) => return st,
    };
    // SAFETY: caller upholds `RtlQueryRegistryValues` contract on `table` and `context`.
    let captured = match unsafe { CapturedQuery::capture(table, context) } {
        Ok(captured) => captured,
        Err(st) => return st,
    };
    run_query(key, captured)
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
    if table.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller upholds `RtlQueryRegistryValuesEx` contract on `path`.
    let target = match unsafe { RelativeTarget::capture(relative_to, path) } {
        Ok(target) => target,
        Err(st) => return st,
    };
    let key = match top_key(target) {
        Ok(key) => key,
        Err(st) => return st,
    };
    // SAFETY: caller upholds `RtlQueryRegistryValuesEx` contract on `table` and `context`.
    let captured = match unsafe { CapturedQuery::capture(table, context) } {
        Ok(captured) => captured,
        Err(st) => return st,
    };
    run_query(key, captured)
}
