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

use crate::kcore::mutex::{ExAcquireFastMutex, ExReleaseFastMutex, ExTryToAcquireFastMutex};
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

/// Atomically increment optional driver counter if non-null.
///
/// # Safety
/// `counter` is null or a valid 4-byte-aligned `i32` pointer.
#[inline]
unsafe fn inc_optional(counter: *mut i32) {
    if !counter.is_null() {
        // SAFETY: caller-supplied 4-byte aligned counter (e.g. NTFS SCB stats).
        unsafe { AtomicI32::from_ptr(counter).fetch_add(1, Ordering::Relaxed) };
    }
}

/// Return the owning FCB header's `FastMutex` pointer (or null).
///
/// # Safety
/// `eof` is a valid initialized `FsRtlEofLock`.
#[inline]
unsafe fn header_mutex(eof: *const FsRtlEofLock) -> *mut FAST_MUTEX {
    // SAFETY: `eof` was initialized by `FsRtlInitializeEofLock` with a live FCB header.
    unsafe {
        let hdr = (*eof).header;
        if hdr.is_null() {
            core::ptr::null_mut()
        } else {
            (*hdr).FastMutex
        }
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
    // SAFETY: per caller contract.
    unsafe {
        (*eof).owner_thread = core::ptr::null_mut();
        let head = &raw mut (*eof).wait_list;
        (*head).Flink = head;
        (*head).Blink = head;
        (*eof).header = header;
        (*eof).flags = 0;
        (*eof).reserved = 0;
        (*eof).recursion_count = 0;
    }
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
    // SAFETY: per caller contract.
    let fm = unsafe { header_mutex(eof) };
    if !fm.is_null() {
        // SAFETY: valid `FAST_MUTEX`.
        unsafe { ExAcquireFastMutex(fm) };
        // SAFETY: optional counter.
        unsafe { inc_optional(counter) };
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
    // SAFETY: per caller contract.
    let fm = unsafe { header_mutex(eof) };
    if fm.is_null() {
        return 0;
    }
    // SAFETY: valid `FAST_MUTEX`.
    let got = unsafe { ExTryToAcquireFastMutex(fm) };
    if got != 0 {
        // SAFETY: optional counter.
        unsafe { inc_optional(counter) };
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
    // SAFETY: optional counter.
    unsafe { inc_optional(counter) };
    // SAFETY: per caller contract.
    let fm = unsafe { header_mutex(eof) };
    if !fm.is_null() {
        // SAFETY: current thread holds `fm`.
        unsafe { ExReleaseFastMutex(fm) };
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
    let me = thread::current();
    loop {
        // SAFETY: caller holds `eof->header->FastMutex`.
        let owner = unsafe { (*eof).owner_thread };
        if owner.is_null() {
            // SAFETY: caller holds `eof->header->FastMutex`.
            unsafe {
                (*eof).owner_thread = me;
                (*eof).recursion_count = 1;
            }
            return;
        }
        if owner == me {
            // SAFETY: caller holds `eof->header->FastMutex`.
            unsafe {
                (*eof).recursion_count = (*eof).recursion_count.saturating_add(1);
            }
            return;
        }
        // Enqueue a stack waiter on `eof->wait_list`, drop mutex, wait, and retry.
        let mut waiter = MaybeUninit::<EofWaiter>::zeroed();
        let wptr = waiter.as_mut_ptr();
        // SAFETY: stack-owned `EofWaiter` stays alive until signalled and unlinked.
        let event = unsafe {
            let ev = &raw mut (*wptr).event;
            wait::init_event_raw(ev, crate::kcore::EventKind::Notification, false);
            let head = &raw mut (*eof).wait_list;
            let blink = (*head).Blink;
            (*wptr).entry.Flink = head;
            (*wptr).entry.Blink = blink;
            (*blink).Flink = &raw mut (*wptr).entry;
            (*head).Blink = &raw mut (*wptr).entry;
            ev
        };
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
    // SAFETY: `eof` is initialized and `fm_guard` holds `eof->header->FastMutex`.
    unsafe {
        acquire_eof_under_mutex(eof, |event| {
            drop(fm_guard.take());
            wait::wait(Some(event.cast()), None);
            fm_guard = Some(crate::kcore::mutex::FastMutexGuard::acquire(fm));
        });
        inc_optional(counter);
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
    // SAFETY: per caller contract.
    let fm = unsafe { header_mutex(eof) };
    if fm.is_null() {
        return;
    }
    let mut wake_event: *mut KEVENT = core::ptr::null_mut();
    // SAFETY: valid `FAST_MUTEX`.
    unsafe {
        let _fm = crate::kcore::mutex::FastMutexGuard::acquire(fm);
        inc_optional(counter);
        if (*eof).recursion_count > 1 {
            (*eof).recursion_count -= 1;
        } else {
            (*eof).recursion_count = 0;
            (*eof).owner_thread = core::ptr::null_mut();
            let head = &raw mut (*eof).wait_list;
            let first = (*head).Flink;
            if !first.is_null() && first != head {
                let next = (*first).Flink;
                (*head).Flink = next;
                (*next).Blink = head;
                (*first).Flink = first;
                (*first).Blink = first;
                let wptr = first.cast::<EofWaiter>();
                wake_event = &raw mut (*wptr).event;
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
    let me = thread::current();
    // SAFETY: caller holds `eof->header->FastMutex` per `FsRtlGetIoAtEof` contract.
    unsafe {
        let owner = (*eof).owner_thread;
        if owner == me {
            (*eof).recursion_count = (*eof).recursion_count.saturating_add(1);
            acquired.write(1);
            return STATUS_SUCCESS;
        }
        let end_off = if starting_offset < 0 {
            starting_offset
        } else {
            starting_offset.saturating_add(i64::try_from(length).unwrap_or(i64::MAX))
        };
        let hdr = (*eof).header;
        let vdl = if hdr.is_null() {
            0
        } else {
            (*hdr).Common.ValidDataLength
        };
        if owner.is_null() {
            // Fast path: uncontended EOF lock — take it immediately.
            (*eof).owner_thread = me;
            (*eof).recursion_count = 1;
            acquired.write(1);
            return STATUS_SUCCESS;
        }
        // Contended: if I/O stays strictly within existing ValidDataLength, no EOF lock needed.
        if starting_offset >= 0 && end_off <= vdl {
            acquired.write(0);
            return STATUS_SUCCESS;
        }
        if wait_flag == 0 {
            acquired.write(0);
            return STATUS_SUCCESS;
        }
        let fm = header_mutex(eof);
        if !fm.is_null() {
            acquire_eof_under_mutex(eof, |event| {
                ExReleaseFastMutex(fm);
                wait::wait(Some(event.cast()), None);
                ExAcquireFastMutex(fm);
            });
            inc_optional(counter);
            acquired.write(1);
        } else {
            acquired.write(0);
        }
    }
    STATUS_SUCCESS
}
