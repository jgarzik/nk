//! Tunnel caches in a file system's volume control block: the exports
//! over `crate::lib::fsrtl::tunnel`.
//!
//! The `TUNNEL` is the file system's memory: its fast mutex serialises
//! the routines, its `NumEntries` counts the entries, and `Cache` points
//! to NK's record of them, a pool block made with the first entry and
//! freed by `FsRtlDeleteTunnelCache`. Without memory an entry is not
//! remembered, as on Windows. The timer queue the structure
//! declares is left empty: NK keeps the entries' order in its record.
//! The limits are read from the registry at boot (`fsrtl::init`).

#![allow(non_snake_case)]

pub(super) use super::limits;
pub(super) use crate::kcore::time;
use crate::lib::fsrtl::tunnel::{Case, Entry, Tunnel};
pub(super) use crate::memory::pool;
pub(super) use crate::rtl::string::Wide;
pub(super) use alloc::vec::Vec;
pub(super) use nk_ntabi::fsrtl::{TUNNEL, TUNNEL_FLAG_KEY_SHORT, TUNNEL_FLAG_MATCH_CASE};
pub(super) use nk_ntabi::io::UNICODE_STRING;

/// The pool tag of a long name handed back in a fresh buffer.
const TAG_NAME: u32 = u32::from_le_bytes(*b"Tun4");

/// The pool tag of a cache's record.
const TAG_RECORD: u32 = u32::from_le_bytes(*b"TunL");

/// Run `f` on the cache's record with its mutex held, keeping
/// `NumEntries` in step; `None` if there was no memory for a record.
///
/// # Safety
/// `cache` is an initialised tunnel cache; the caller is at or below
/// `APC_LEVEL`.
pub(super) unsafe fn locked<R>(cache: *mut TUNNEL, f: impl FnOnce(&mut Tunnel) -> R) -> Option<R> {
    let base = cache.cast::<u8>();
    let mutex = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, Mutex))
        .cast();
    // SAFETY: `cache` is an initialized `TUNNEL` and caller is at or below `APC_LEVEL`.
    let _fm = unsafe { crate::kcore::mutex::FastMutexGuard::acquire(mutex) };
    let slot = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, Cache))
        .cast::<*mut core::ffi::c_void>();
    // SAFETY: `slot` points to `cache.Cache`, exclusively accessed under `cache.Mutex`.
    let mut record = unsafe { slot.read_unaligned() }.cast::<Tunnel>();
    if record.is_null()
        && let Ok(fresh_box) = pool::PoolBox::try_new(TAG_RECORD, Tunnel::default())
    {
        let fresh = fresh_box.into_raw();
        // SAFETY: `slot` points to `cache.Cache`, exclusively accessed under `cache.Mutex`.
        unsafe { slot.write_unaligned(fresh.cast()) };
        record = fresh;
    }
    if record.is_null() {
        return None;
    }
    // SAFETY: `record` is a non-null `Tunnel` owned by `cache` and protected by `cache.Mutex`.
    let tunnel = unsafe { &mut *record };
    let r = f(tunnel);
    let len = u16::try_from(tunnel.len()).unwrap_or(u16::MAX);
    let num_entries = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, NumEntries))
        .cast::<u16>();
    // SAFETY: `num_entries` points to `cache.NumEntries`, exclusively accessed under `cache.Mutex`.
    unsafe { num_entries.write_unaligned(len) };
    Some(r)
}

/// `items` in a vector, or `None` without memory for it.
pub(super) fn copied<T>(items: impl ExactSizeIterator<Item = T>) -> Option<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(items.len()).ok()?;
    v.extend(items);
    Some(v)
}

fn now() -> i64 {
    time::system_time() as i64
}

fn copy_units_to_unicode(dst: &mut UNICODE_STRING, units: &[u16]) {
    let byte_len = u16::try_from(units.len().saturating_mul(2)).unwrap_or(u16::MAX);
    let (copy_bytes, terminate) = crate::lib::rtl::counted::copy(byte_len, dst.MaximumLength);
    dst.Length = copy_bytes;
    if !dst.Buffer.is_null() {
        if copy_bytes > 0 {
            // SAFETY: caller's `UNICODE_STRING.Buffer` is writable for `MaximumLength >= copy_bytes`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    units.as_ptr().cast::<u8>(),
                    dst.Buffer.cast::<u8>(),
                    usize::from(copy_bytes),
                );
            }
        }
        if terminate {
            let term = dst.Buffer.wrapping_add(usize::from(copy_bytes) / 2);
            // SAFETY: `terminate` holds only when `copy_bytes + 2 <= MaximumLength`.
            unsafe { term.write_unaligned(0) };
        }
    }
}

/// Core implementation shared by `FsRtlAddToTunnelCache` and `FsRtlAddToTunnelCacheEx`.
///
/// # Safety
/// `cache` is an initialised tunnel cache; the names are counted strings;
/// `data` is readable for `data_length` bytes.
pub(super) unsafe fn add_to_tunnel_cache(
    cache: *mut TUNNEL,
    directory: u64,
    short: *const UNICODE_STRING,
    long: *const UNICODE_STRING,
    flags: u32,
    data_length: u32,
    data: *const u8,
) {
    let limits = limits();
    if limits.off() {
        return;
    }
    // SAFETY: `data` is readable for `data_length` bytes as supplied by the caller.
    let Some(data_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(data, data_length as usize) })
    else {
        return;
    };
    // SAFETY: `short` is a caller-supplied counted `UNICODE_STRING`.
    let short_wide = unsafe { Wide::of(short) };
    // SAFETY: `long` is a caller-supplied counted `UNICODE_STRING`.
    let long_wide = unsafe { Wide::of(long) };
    let (Some(short), Some(long), Some(data)) = (
        copied(short_wide.units()),
        copied(long_wide.units()),
        data_view.try_to_vec(),
    ) else {
        return;
    };
    let entry = Entry {
        directory,
        by_short: flags & TUNNEL_FLAG_KEY_SHORT != 0,
        short,
        long,
        data,
        time: 0,
    };
    // SAFETY: `cache` is an initialized `TUNNEL` and caller is at or below `APC_LEVEL`.
    unsafe { locked(cache, |t| t.add(entry, now(), limits, case_of(flags))) };
}

/// Core implementation shared by `FsRtlFindInTunnelCache` and `FsRtlFindInTunnelCacheEx`.
///
/// # Safety
/// `cache` is an initialised tunnel cache; `name` is a counted string;
/// the outputs are writable counted strings and a data buffer large enough
/// for what the file system stored.
#[allow(clippy::too_many_arguments)] // `FsRtlFindInTunnelCacheEx`'s own eight
pub(super) unsafe fn find_in_tunnel_cache(
    cache: *mut TUNNEL,
    directory: u64,
    name: *const UNICODE_STRING,
    short: *mut UNICODE_STRING,
    long: *mut UNICODE_STRING,
    flags: u32,
    data_length: *mut u32,
    data: *mut u8,
) -> bool {
    let limits = limits();
    if limits.off() {
        return false;
    }
    // SAFETY: `name` is a caller-supplied counted `UNICODE_STRING`.
    let Some(key) = copied(unsafe { Wide::of(name) }.units()) else {
        return false;
    };
    // SAFETY: `cache` is an initialized `TUNNEL` and caller is at or below `APC_LEVEL`.
    let Some(Some(found)) = (unsafe {
        locked(cache, |t| {
            t.find(directory, &key, now(), limits, case_of(flags))
                .cloned()
        })
    }) else {
        return false;
    };
    // SAFETY: `short` is readable/writable per caller contract.
    let mut short_val = unsafe { short.read_unaligned() };
    copy_units_to_unicode(&mut short_val, &found.short);
    // SAFETY: `long` is readable/writable per caller contract.
    let mut long_val = unsafe { long.read_unaligned() };
    let bytes = found.long.len() * 2;
    if usize::from(long_val.MaximumLength) >= bytes {
        copy_units_to_unicode(&mut long_val, &found.long);
    } else {
        let Ok(bytes_u16) = u16::try_from(bytes) else {
            return false;
        };
        let Ok(buffer_block) = pool::PoolBlock::try_alloc(bytes, TAG_NAME) else {
            return false;
        };
        let buffer = buffer_block.into_raw().cast::<u16>();
        // SAFETY: `buffer` is a fresh allocation of `bytes` bytes for `found.long`.
        unsafe { core::ptr::copy_nonoverlapping(found.long.as_ptr(), buffer, found.long.len()) };
        long_val = UNICODE_STRING {
            Length: bytes_u16,
            MaximumLength: bytes_u16,
            Buffer: buffer,
        };
    }
    // SAFETY: `data_length` is readable/writable per caller contract.
    let len_val = unsafe { data_length.read_unaligned() };
    let n = found.data.len().min(len_val as usize);
    if !data.is_null() && n > 0 {
        // SAFETY: `data` is writable for `len_val >= n` bytes per caller contract.
        unsafe { core::ptr::copy_nonoverlapping(found.data.as_ptr(), data, n) };
    }
    // SAFETY: `short` is writable per caller contract.
    unsafe { short.write_unaligned(short_val) };
    // SAFETY: `long` is writable per caller contract.
    unsafe { long.write_unaligned(long_val) };
    // SAFETY: `data_length` is writable per caller contract.
    unsafe { data_length.write_unaligned(u32::try_from(found.data.len()).unwrap_or(u32::MAX)) };
    true
}

/// How the `Ex` routines' flags compare names.
fn case_of(flags: u32) -> Case {
    if flags & TUNNEL_FLAG_MATCH_CASE != 0 {
        Case::Match
    } else {
        Case::Ignore
    }
}
