//! WDK driver DDI exports extracted from `kernel/fsrtl/tunnel.rs`.

#![allow(non_snake_case)]

use super::super::limits;
use super::super::tunnel::*;
use crate::kcore::mutex::init_fast_mutex;
use crate::lib::fsrtl::tunnel::Tunnel;
use nk_ntabi::fsrtl::{TUNNEL, TUNNEL_FLAG_KEY_SHORT};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::LIST_ENTRY;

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
        unsafe { super::super::free_pool(record.cast()) };
    }
    // SAFETY: `slot` points to `cache.Cache` in an exclusively owned `TUNNEL`.
    unsafe { slot.write_unaligned(core::ptr::null_mut()) };
    let num_entries = base
        .wrapping_add(core::mem::offset_of!(TUNNEL, NumEntries))
        .cast::<u16>();
    // SAFETY: `num_entries` points to `cache.NumEntries` in an exclusively owned `TUNNEL`.
    unsafe { num_entries.write_unaligned(0) };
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
