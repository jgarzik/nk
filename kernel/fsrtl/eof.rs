//! File-system EOF locks (`FsRtl*EofLock`, `FsRtlGetIoAtEof`) and FCB header
//! mutex helpers (`FsRtl*HeaderMutex`), matching Windows 10 `ntoskrnl.exe` ABI
//! used by `ntfs.sys`.
//!
//! Layout of `EOF_LOCK` (`0x28` bytes, verified against `ntoskrnl.exe`
//! `FsRtlInitializeEofLock` / `FsRtlGetIoAtEof` / `FsRtlAcquireHeaderMutex`):
//! - `+0x00`: `owner_thread: *mut c_void` (current `KTHREAD*` holding EOF lock, or null)
//! - `+0x08`: `wait_list: LIST_ENTRY` (circular doubly-linked list of stack-owned waiters)
//! - `+0x18`: `header: *mut FSRTL_ADVANCED_FCB_HEADER` (`FastMutex` at `+0x30`)
//! - `+0x20`: `flags: u32`, `+0x24`: `pad: u16`, `+0x26`: `recursion_count: u16`

#![allow(non_snake_case)]

use crate::kcore::mutex::{FastMutexMode, acquire_fast_mutex, release_fast_mutex};
use crate::kcore::thread;
use crate::kcore::thread::Thread;
use crate::kcore::wait;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicI32, Ordering};
use nk_ntabi::fsrtl::FSRTL_ADVANCED_FCB_HEADER;
use nk_ntabi::ke::{FAST_MUTEX, KEVENT, LIST_ENTRY};
use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};

/// Windows 10 `FSRTL_EOF_LOCK` (`0x28` bytes).
#[repr(C)]
pub(crate) struct FsRtlEofLock {
    pub owner_thread: *mut Thread,
    pub wait_list: LIST_ENTRY,
    pub header: *mut FSRTL_ADVANCED_FCB_HEADER,
    pub flags: u32,
    pub reserved: u16,
    pub recursion_count: u16,
}

const _: () = assert!(size_of::<FsRtlEofLock>() == 0x28);

/// Stack-allocated wait node linked into `FsRtlEofLock::wait_list`.
#[repr(C)]
struct EofWaiter {
    entry: LIST_ENTRY,
    event: KEVENT,
}

/// Return the owning FCB header's `FastMutex` pointer (or null).
///
/// # Safety
/// `eof` is a live initialized `FsRtlEofLock`.
#[inline]
unsafe fn header_mutex(eof: *const FsRtlEofLock) -> *mut FAST_MUTEX {
    let header_slot = eof
        .wrapping_byte_add(core::mem::offset_of!(FsRtlEofLock, header))
        .cast::<*mut FSRTL_ADVANCED_FCB_HEADER>();
    // SAFETY: `eof` was initialized by `FsRtlInitializeEofLock`; `header` is immutable after init.
    let hdr = unsafe { header_slot.read() };
    if hdr.is_null() {
        core::ptr::null_mut()
    } else {
        let fm_slot = hdr
            .wrapping_byte_add(core::mem::offset_of!(FSRTL_ADVANCED_FCB_HEADER, FastMutex))
            .cast::<*mut FAST_MUTEX>();
        // SAFETY: `hdr` is the live `FSRTL_ADVANCED_FCB_HEADER` referenced by `eof`.
        unsafe { fm_slot.read() }
    }
}

/// `FsRtlInitializeEofLock`: initialize an embedded `FSRTL_EOF_LOCK` and bind
/// it to `header`.
///
/// # Safety
/// `eof` is writable (`0x28` bytes); `header` is the owning advanced FCB header.
pub(crate) unsafe extern "C" fn FsRtlInitializeEofLock(
    eof: *mut FsRtlEofLock,
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
) {
    if eof.is_null() {
        return;
    }
    let head = eof
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(FsRtlEofLock, wait_list))
        .cast::<LIST_ENTRY>();
    // SAFETY: `eof` is a non-null writable `FsRtlEofLock` (0x28 bytes) supplied by the caller.
    unsafe {
        eof.write(FsRtlEofLock {
            owner_thread: core::ptr::null_mut(),
            wait_list: LIST_ENTRY {
                Flink: head,
                Blink: head,
            },
            header,
            flags: 0,
            reserved: 0,
            recursion_count: 0,
        })
    };
}

/// `FsRtlAcquireHeaderMutex`: acquire `eof->header->FastMutex` and optionally
/// increment `*counter`.
///
/// # Safety
/// `eof` is an initialized `FsRtlEofLock` with a valid `FastMutex`.
pub(crate) unsafe extern "C" fn FsRtlAcquireHeaderMutex(eof: *mut FsRtlEofLock, counter: *mut i32) {
    if eof.is_null() {
        return;
    }
    // SAFETY: `eof` is a live initialized `FsRtlEofLock`.
    let fm = unsafe { header_mutex(eof) };
    if !fm.is_null() {
        // SAFETY: valid `FAST_MUTEX`.
        unsafe { acquire_fast_mutex(fm, FastMutexMode::RaiseIrql) };
        if !counter.is_null() {
            // SAFETY: `counter` is a caller-supplied 4-byte aligned `i32` counter.
            unsafe { AtomicI32::from_ptr(counter) }.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// `FsRtlTryToAcquireHeaderMutex`: try to acquire `eof->header->FastMutex`
/// without blocking; returns `1` if acquired, `0` otherwise.
///
/// # Safety
/// `eof` is an initialized `FsRtlEofLock` with a valid `FastMutex`.
pub(crate) unsafe extern "C" fn FsRtlTryToAcquireHeaderMutex(
    eof: *mut FsRtlEofLock,
    counter: *mut i32,
) -> u8 {
    if eof.is_null() {
        return 0;
    }
    // SAFETY: `eof` is a live initialized `FsRtlEofLock`.
    let fm = unsafe { header_mutex(eof) };
    if fm.is_null() {
        return 0;
    }
    // SAFETY: valid `FAST_MUTEX`.
    let got = u8::from(unsafe { acquire_fast_mutex(fm, FastMutexMode::TryRaiseIrql) });
    if got != 0 && !counter.is_null() {
        // SAFETY: `counter` is a caller-supplied 4-byte aligned `i32` counter.
        unsafe { AtomicI32::from_ptr(counter) }.fetch_add(1, Ordering::Relaxed);
    }
    got
}

/// `FsRtlReleaseHeaderMutex`: release `eof->header->FastMutex` and optionally
/// increment `*counter`.
///
/// # Safety
/// Current thread holds `eof->header->FastMutex`.
pub(crate) unsafe extern "C" fn FsRtlReleaseHeaderMutex(eof: *mut FsRtlEofLock, counter: *mut i32) {
    if eof.is_null() {
        return;
    }
    if !counter.is_null() {
        // SAFETY: `counter` is a caller-supplied 4-byte aligned `i32` counter.
        unsafe { AtomicI32::from_ptr(counter) }.fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: `eof` is a live initialized `FsRtlEofLock`.
    let fm = unsafe { header_mutex(eof) };
    if !fm.is_null() {
        // SAFETY: current thread holds `fm`.
        unsafe { release_fast_mutex(fm, true) };
    }
}

/// Internal helper: acquire EOF ownership while caller holds the header's
/// `FAST_MUTEX`. When another thread holds `eof`, enqueues a stack waiter and
/// calls `wait_on_event` (which must drop the mutex, wait on the event, and
/// re-acquire the mutex).
///
/// # Safety
/// `eof` is initialized, caller holds `eof->header->FastMutex`, IRQL <= `APC_LEVEL`.
unsafe fn acquire_eof_under_mutex(
    eof: *mut FsRtlEofLock,
    mut wait_on_event: impl FnMut(*mut KEVENT),
) {
    let me = thread::CurrentThread::current().ptr();
    loop {
        // SAFETY: caller holds `eof->header->FastMutex`.
        let owner = unsafe { (*eof).owner_thread };
        if owner.is_null() {
            // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
            unsafe { (*eof).owner_thread = me };
            // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
            unsafe { (*eof).recursion_count = 1 };
            return;
        }
        if owner == me {
            // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
            let next_count = unsafe { (*eof).recursion_count }.saturating_add(1);
            // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
            unsafe { (*eof).recursion_count = next_count };
            return;
        }
        // Enqueue a stack waiter on `eof->wait_list`, drop mutex, wait, and retry.
        let mut waiter = MaybeUninit::<EofWaiter>::zeroed();
        let wbase = waiter.as_mut_ptr().cast::<u8>();
        let event = wbase
            .wrapping_add(core::mem::offset_of!(EofWaiter, event))
            .cast::<KEVENT>();
        // SAFETY: `event` points to the `KEVENT` inside stack-allocated `waiter`.
        unsafe { wait::init_event_raw(event, crate::kcore::EventKind::Notification, false) };
        let head = eof
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(FsRtlEofLock, wait_list))
            .cast::<LIST_ENTRY>();
        // SAFETY: caller holds `eof->header->FastMutex`, protecting `eof->wait_list`.
        let blink = unsafe { (*head).Blink };
        let entry = wbase
            .wrapping_add(core::mem::offset_of!(EofWaiter, entry))
            .cast::<LIST_ENTRY>();
        // SAFETY: `entry` points to the `LIST_ENTRY` inside stack-allocated `waiter`.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: head,
                Blink: blink,
            })
        };
        // SAFETY: `blink` is the current tail of `eof->wait_list` under `FastMutex`.
        unsafe { (*blink).Flink = entry };
        // SAFETY: `head` is `eof->wait_list`, exclusively mutated under `FastMutex`.
        unsafe { (*head).Blink = entry };
        wait_on_event(event);
    }
}

/// `FsRtlAcquireEofLock`: acquire exclusive EOF ownership on `eof`.
///
/// # Safety
/// `eof` is an initialized `FsRtlEofLock`; IRQL <= `APC_LEVEL`.
pub(crate) unsafe extern "C" fn FsRtlAcquireEofLock(eof: *mut FsRtlEofLock, counter: *mut i32) {
    if eof.is_null() {
        return;
    }
    // SAFETY: `eof` is an initialized `FsRtlEofLock`.
    let fm = unsafe { header_mutex(eof) };
    if fm.is_null() {
        return;
    }
    // SAFETY: `fm` is an initialized `FAST_MUTEX` at <= APC_LEVEL.
    let mut fm_guard = Some(unsafe { crate::kcore::mutex::FastMutexGuard::acquire(fm) });
    let wait_cb = |event: *mut KEVENT| {
        drop(fm_guard.take());
        // SAFETY: `event` is the initialized stack `KEVENT` from `acquire_eof_under_mutex`.
        unsafe { wait::wait(Some(event.cast()), None) };
        // SAFETY: `fm` is the live `FAST_MUTEX` of `eof->header` at `<= APC_LEVEL`.
        fm_guard = Some(unsafe { crate::kcore::mutex::FastMutexGuard::acquire(fm) });
    };
    // SAFETY: `eof` is initialized and `fm_guard` holds `eof->header->FastMutex`.
    unsafe { acquire_eof_under_mutex(eof, wait_cb) };
    if !counter.is_null() {
        // SAFETY: `counter` is a caller-supplied 4-byte aligned `i32` counter.
        unsafe { AtomicI32::from_ptr(counter) }.fetch_add(1, Ordering::Relaxed);
    }
}

/// `FsRtlReleaseEofLock`: release one recursion level of EOF ownership on `eof`,
/// waking the next waiter (if any) when recursion reaches zero.
///
/// # Safety
/// Current thread holds `eof`.
pub(crate) unsafe extern "C" fn FsRtlReleaseEofLock(eof: *mut FsRtlEofLock, counter: *mut i32) {
    if eof.is_null() {
        return;
    }
    // SAFETY: `eof` is a live initialized `FsRtlEofLock`.
    let fm = unsafe { header_mutex(eof) };
    if fm.is_null() {
        return;
    }
    let mut wake_event: *mut KEVENT = core::ptr::null_mut();
    {
        // SAFETY: `fm` is the live `FAST_MUTEX` of `eof->header` at `<= APC_LEVEL`.
        let _fm = unsafe { crate::kcore::mutex::FastMutexGuard::acquire(fm) };
        if !counter.is_null() {
            // SAFETY: `counter` is a caller-supplied 4-byte aligned `i32` counter.
            unsafe { AtomicI32::from_ptr(counter) }.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: `_fm` holds `eof->header->FastMutex`, protecting `eof`.
        let count = unsafe { (*eof).recursion_count };
        if count > 1 {
            // SAFETY: `_fm` holds `eof->header->FastMutex`, protecting `eof`.
            unsafe { (*eof).recursion_count = count - 1 };
        } else {
            // SAFETY: `_fm` holds `eof->header->FastMutex`, protecting `eof`.
            unsafe { (*eof).recursion_count = 0 };
            // SAFETY: `_fm` holds `eof->header->FastMutex`, protecting `eof`.
            unsafe { (*eof).owner_thread = core::ptr::null_mut() };
            let head = eof
                .cast::<u8>()
                .wrapping_add(core::mem::offset_of!(FsRtlEofLock, wait_list))
                .cast::<LIST_ENTRY>();
            // SAFETY: `_fm` holds `eof->header->FastMutex`, protecting `eof->wait_list`.
            let first = unsafe { (*head).Flink };
            if !first.is_null() && first != head {
                // SAFETY: `first` is a live waiter node linked into `eof->wait_list`.
                let next = unsafe { (*first).Flink };
                // SAFETY: `_fm` holds `eof->header->FastMutex`, protecting `eof->wait_list`.
                unsafe { (*head).Flink = next };
                // SAFETY: `next` is a live node (or `head`) in `eof->wait_list`.
                unsafe { (*next).Blink = head };
                // SAFETY: `first` is unlinked from `eof->wait_list`; reset its links to self.
                unsafe {
                    first.write(LIST_ENTRY {
                        Flink: first,
                        Blink: first,
                    })
                };
                wake_event = first
                    .cast::<u8>()
                    .wrapping_add(core::mem::offset_of!(EofWaiter, event))
                    .cast::<KEVENT>();
            }
        }
    }
    if !wake_event.is_null() {
        // SAFETY: unlinked waiter is still waiting on its stack `KEVENT`.
        unsafe { wait::set_event_raw(wake_event, 1) };
    }
}

/// `FsRtlGetIoAtEof`: check whether I/O at `[starting_offset, starting_offset + length)`
/// requires EOF serialization; acquires `eof` if needed and sets `*acquired = 1`
/// (or `0` if EOF lock was not acquired).
///
/// # Safety
/// `eof` is initialized (and caller holds `eof->header->FastMutex`, matching
/// `ntoskrnl.exe` `FsRtlGetIoAtEof`); `acquired` is writable.
pub(crate) unsafe extern "C" fn FsRtlGetIoAtEof(
    eof: *mut FsRtlEofLock,
    counter: *mut i32,
    starting_offset: i64,
    length: u64,
    wait_flag: u8,
    acquired: *mut u8,
) -> NTSTATUS {
    if eof.is_null() || acquired.is_null() {
        return STATUS_SUCCESS;
    }
    let me = thread::CurrentThread::current().ptr();
    // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
    let owner = unsafe { (*eof).owner_thread };
    if owner == me {
        // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
        let next_count = unsafe { (*eof).recursion_count }.saturating_add(1);
        // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
        unsafe { (*eof).recursion_count = next_count };
        // SAFETY: `acquired` is a non-null writable output pointer supplied by the caller.
        unsafe { acquired.write(1) };
        return STATUS_SUCCESS;
    }
    // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
    let hdr = unsafe { (*eof).header };
    let vdl = if hdr.is_null() {
        0
    } else {
        // SAFETY: `hdr` is the live `FSRTL_ADVANCED_FCB_HEADER` referenced by `eof`.
        unsafe { (*hdr).Common.ValidDataLength }
    };
    if owner.is_null() {
        // Fast path: uncontended EOF lock — take it immediately.
        // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
        unsafe { (*eof).owner_thread = me };
        // SAFETY: caller holds `eof->header->FastMutex`, giving exclusive access to `eof`.
        unsafe { (*eof).recursion_count = 1 };
        // SAFETY: `acquired` is a non-null writable output pointer supplied by the caller.
        unsafe { acquired.write(1) };
        return STATUS_SUCCESS;
    }
    // Contended: if I/O stays strictly within existing ValidDataLength, no EOF lock needed.
    if !nk_fsrtl::fastio::eof_needs_lock(starting_offset, length, vdl) || wait_flag == 0 {
        // SAFETY: `acquired` is a non-null writable output pointer supplied by the caller.
        unsafe { acquired.write(0) };
        return STATUS_SUCCESS;
    }
    // SAFETY: `eof` is an initialized `FsRtlEofLock`.
    let fm = unsafe { header_mutex(eof) };
    if !fm.is_null() {
        let wait_cb = |event: *mut KEVENT| {
            // SAFETY: caller holds `fm` upon entering `FsRtlGetIoAtEof`.
            unsafe { release_fast_mutex(fm, true) };
            // SAFETY: `event` is the initialized stack `KEVENT` from `acquire_eof_under_mutex`.
            unsafe { wait::wait(Some(event.cast()), None) };
            // SAFETY: `fm` is the live `FAST_MUTEX` of `eof->header` at `<= APC_LEVEL`.
            unsafe { acquire_fast_mutex(fm, FastMutexMode::RaiseIrql) };
        };
        // SAFETY: `eof` is initialized and caller holds `eof->header->FastMutex`.
        unsafe { acquire_eof_under_mutex(eof, wait_cb) };
        if !counter.is_null() {
            // SAFETY: `counter` is a caller-supplied 4-byte aligned `i32` counter.
            unsafe { AtomicI32::from_ptr(counter) }.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: `acquired` is a non-null writable output pointer supplied by the caller.
        unsafe { acquired.write(1) };
    } else {
        // SAFETY: `acquired` is a non-null writable output pointer supplied by the caller.
        unsafe { acquired.write(0) };
    }
    STATUS_SUCCESS
}
