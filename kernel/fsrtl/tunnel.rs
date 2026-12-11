//! Tunnel caches in a file system's volume control block: the exports
//! over `nk_fsrtl::tunnel`.
//!
//! The `TUNNEL` is the file system's memory: its fast mutex serialises
//! the routines, its `NumEntries` counts the entries, and `Cache` points
//! to NK's record of them, a pool block made with the first entry and
//! freed by `FsRtlDeleteTunnelCache`. Without memory an entry is not
//! remembered, as on Windows. The timer queue the structure
//! declares is left empty: NK keeps the entries' order in its record.
//! The limits are read from the registry at boot (`fsrtl::init`).

#![allow(non_snake_case)]

use super::limits;
use crate::kcore::mutex::init_fast_mutex;
use crate::kcore::time;
use crate::memory::pool;
use crate::rtl::string::Wide;
use alloc::vec::Vec;
use nk_fsrtl::tunnel::{Case, Entry, Tunnel};
use nk_ntabi::fsrtl::{TUNNEL, TUNNEL_FLAG_KEY_SHORT, TUNNEL_FLAG_MATCH_CASE};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::LIST_ENTRY;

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
unsafe fn locked<R>(cache: *mut TUNNEL, f: impl FnOnce(&mut Tunnel) -> R) -> Option<R> {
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
fn copied<T>(items: impl ExactSizeIterator<Item = T>) -> Option<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(items.len()).ok()?;
    v.extend(items);
    Some(v)
}

fn now() -> i64 {
    time::system_time() as i64
}

/// [`FsRtlInitializeTunnelCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitializetunnelcache):
/// an empty cache.
///
/// # Safety
/// `cache` is the file system's writable `TUNNEL`.
pub(crate) unsafe extern "C" fn FsRtlInitializeTunnelCache(cache: *mut TUNNEL) {
    let base = cache.cast::<u8>();
    let mutex = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, Mutex))
        .cast::<core::mem::MaybeUninit<nk_ntabi::ke::FAST_MUTEX>>();
    // SAFETY: `cache` is a caller-supplied writable `TUNNEL`.
    init_fast_mutex(unsafe { &mut *mutex });
    let slot = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, Cache))
        .cast::<*mut core::ffi::c_void>();
    // SAFETY: `slot` points to `cache.Cache` in a writable `TUNNEL`.
    unsafe { slot.write_unaligned(core::ptr::null_mut()) };
    let queue = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, TimerQueue))
        .cast::<LIST_ENTRY>();
    // SAFETY: `queue` points to `cache.TimerQueue` in a writable `TUNNEL`.
    unsafe {
        queue.write_unaligned(LIST_ENTRY {
            Flink: queue,
            Blink: queue,
        })
    };
    let num_entries = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, NumEntries))
        .cast::<u16>();
    // SAFETY: `num_entries` points to `cache.NumEntries` in a writable `TUNNEL`.
    unsafe { num_entries.write_unaligned(0) };
}

/// [`FsRtlDeleteTunnelCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtldeletetunnelcache):
/// forget every entry and free the record. Nothing is done with
/// tunnelling off, as on Windows.
///
/// # Safety
/// `cache` is an initialised tunnel cache nothing else uses.
pub(crate) unsafe extern "C" fn FsRtlDeleteTunnelCache(cache: *mut TUNNEL) {
    if limits().off() {
        return;
    }
    let base = cache.cast::<u8>();
    let slot = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, Cache))
        .cast::<*mut core::ffi::c_void>();
    // SAFETY: `cache` is exclusively owned during deletion and `slot` points to `cache.Cache`.
    let record = unsafe { slot.read_unaligned() };
    if !record.is_null() {
        // SAFETY: `record` is a live `Tunnel` allocated by `locked` with no remaining aliases.
        unsafe { core::ptr::drop_in_place(record.cast::<Tunnel>()) };
        // SAFETY: `record` was allocated by `pool::alloc` and has been dropped in place.
        unsafe { super::free_pool(record.cast()) };
    }
    // SAFETY: `slot` points to `cache.Cache` in an exclusively owned `TUNNEL`.
    unsafe { slot.write_unaligned(core::ptr::null_mut()) };
    let num_entries = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, NumEntries))
        .cast::<u16>();
    // SAFETY: `num_entries` points to `cache.NumEntries` in an exclusively owned `TUNNEL`.
    unsafe { num_entries.write_unaligned(0) };
}

fn copy_units_to_unicode(dst: &mut UNICODE_STRING, units: &[u16]) {
    let byte_len = u16::try_from(units.len().saturating_mul(2)).unwrap_or(u16::MAX);
    let (copy_bytes, terminate) = nk_rtl::counted::copy(byte_len, dst.MaximumLength);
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
unsafe fn add_to_tunnel_cache(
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
unsafe fn find_in_tunnel_cache(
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

/// [`FsRtlAddToTunnelCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtladdtotunnelcache):
/// remember a file's names and data under its directory's key.
///
/// # Safety
/// `cache` is an initialised tunnel cache; the names are counted
/// strings; `data` is readable for `data_length` bytes.
pub(crate) unsafe extern "C" fn FsRtlAddToTunnelCache(
    cache: *mut TUNNEL,
    directory: u64,
    short: *const UNICODE_STRING,
    long: *const UNICODE_STRING,
    key_by_short: u8,
    data_length: u32,
    data: *const u8,
) {
    // SAFETY: `cache`, `short`, `long`, and `data` satisfy the DDI contract.
    unsafe {
        add_to_tunnel_cache(
            cache,
            directory,
            short,
            long,
            if key_by_short != 0 {
                TUNNEL_FLAG_KEY_SHORT
            } else {
                0
            },
            data_length,
            data,
        );
    }
}

/// [`FsRtlFindInTunnelCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfindintunnelcache):
/// the names and data remembered under `name` in a directory. The short
/// name is copied as far as the caller's buffer holds; a long name the
/// caller's buffer cannot hold gets a pool buffer, which the caller
/// frees. False if nothing is remembered, or if there was no memory for
/// that buffer (where Windows would write through a null pointer).
///
/// # Safety
/// `cache` is an initialised tunnel cache; `name` is a counted string;
/// the outputs are writable counted strings and a data buffer large
/// enough for what the file system stored.
pub(crate) unsafe extern "C" fn FsRtlFindInTunnelCache(
    cache: *mut TUNNEL,
    directory: u64,
    name: *const UNICODE_STRING,
    short: *mut UNICODE_STRING,
    long: *mut UNICODE_STRING,
    data_length: *mut u32,
    data: *mut u8,
) -> u8 {
    // SAFETY: `cache`, `name`, and outputs satisfy the DDI contract.
    u8::from(unsafe {
        find_in_tunnel_cache(cache, directory, name, short, long, 0, data_length, data)
    })
}

/// [`FsRtlDeleteKeyFromTunnelCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtldeletekeyfromtunnelcache):
/// forget every entry of a directory.
///
/// # Safety
/// `cache` is an initialised tunnel cache.
pub(crate) unsafe extern "C" fn FsRtlDeleteKeyFromTunnelCache(cache: *mut TUNNEL, directory: u64) {
    let limits = limits();
    if limits.off() {
        return;
    }
    // SAFETY: per the contract.
    unsafe { locked(cache, |t| t.delete_key(directory, limits)) };
}

/// How the `Ex` routines' flags compare names.
fn case_of(flags: u32) -> Case {
    if flags & TUNNEL_FLAG_MATCH_CASE != 0 {
        Case::Match
    } else {
        Case::Ignore
    }
}

/// `FsRtlAddToTunnelCacheEx` (exported, not documented in the DDI
/// reference; `ntfs.sys`): [`FsRtlAddToTunnelCache`] with flags in place
/// of the key choice, read as the pinned kernel reads them:
/// [`TUNNEL_FLAG_KEY_SHORT`] keys the entry by its short name, and
/// [`TUNNEL_FLAG_MATCH_CASE`] replaces only an entry whose key matches in
/// case too.
///
/// # Safety
/// As [`FsRtlAddToTunnelCache`].
pub(crate) unsafe extern "C" fn FsRtlAddToTunnelCacheEx(
    cache: *mut TUNNEL,
    directory: u64,
    short: *const UNICODE_STRING,
    long: *const UNICODE_STRING,
    flags: u32,
    data_length: u32,
    data: *const u8,
) {
    // SAFETY: `cache`, `short`, `long`, and `data` satisfy the DDI contract.
    unsafe {
        add_to_tunnel_cache(cache, directory, short, long, flags, data_length, data);
    }
}

/// `FsRtlFindInTunnelCacheEx` (exported, not documented in the DDI
/// reference; `ntfs.sys`): [`FsRtlFindInTunnelCache`] with flags before
/// the data, as the pinned kernel takes them: [`TUNNEL_FLAG_MATCH_CASE`]
/// finds only an entry whose key matches `name` in case too.
///
/// # Safety
/// As [`FsRtlFindInTunnelCache`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlFindInTunnelCacheEx(
    cache: *mut TUNNEL,
    directory: u64,
    name: *const UNICODE_STRING,
    short: *mut UNICODE_STRING,
    long: *mut UNICODE_STRING,
    flags: u32,
    data_length: *mut u32,
    data: *mut u8,
) -> u8 {
    // SAFETY: `cache`, `name`, and outputs satisfy the DDI contract.
    u8::from(unsafe {
        find_in_tunnel_cache(
            cache,
            directory,
            name,
            short,
            long,
            flags,
            data_length,
            data,
        )
    })
}
