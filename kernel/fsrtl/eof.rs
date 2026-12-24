//! File-system EOF locks (`FsRtl*EofLock`, `FsRtlGetIoAtEof`) and FCB header
//! mutex helpers (`FsRtl*HeaderMutex`), which `ntfs.sys` imports.
//!
//! No header and no public symbol describes `EOF_LOCK`. The layout below is
//! one with which Microsoft's `ntfs.sys` runs; its size and fields are not
//! measured (`doc/BUGS.md`):
//! - `+0x00`: `owner_thread: *mut c_void` (current `KTHREAD*` holding EOF lock, or null)
//! - `+0x08`: `wait_list: LIST_ENTRY` (circular doubly-linked list of stack-owned waiters)
//! - `+0x18`: `header: *mut FSRTL_ADVANCED_FCB_HEADER` (`FastMutex` at `+0x30`)
//! - `+0x20`: `flags: u32`, `+0x24`: `pad: u16`, `+0x26`: `recursion_count: u16`

#![allow(non_snake_case)]

pub(super) use crate::kcore::thread;
pub(super) use crate::kcore::thread::Thread;
pub(super) use crate::kcore::wait;
pub(super) use core::mem::MaybeUninit;
use nk_ntabi::fsrtl::FSRTL_ADVANCED_FCB_HEADER;
use nk_ntabi::ke::{FAST_MUTEX, KEVENT, LIST_ENTRY};

/// The `EOF_LOCK` a file system hands in (`0x28` bytes).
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
pub(super) struct EofWaiter {
    entry: LIST_ENTRY,
    pub(super) event: KEVENT,
}

/// Return the owning FCB header's `FastMutex` pointer (or null).
///
/// # Safety
/// `eof` is a live initialized `FsRtlEofLock`.
#[inline]
pub(super) unsafe fn header_mutex(eof: *const FsRtlEofLock) -> *mut FAST_MUTEX {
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

/// Internal helper: acquire EOF ownership while caller holds the header's
/// `FAST_MUTEX`. When another thread holds `eof`, enqueues a stack waiter and
/// calls `wait_on_event` (which must drop the mutex, wait on the event, and
/// re-acquire the mutex).
///
/// # Safety
/// `eof` is initialized, caller holds `eof->header->FastMutex`, IRQL <= `APC_LEVEL`.
pub(super) unsafe fn acquire_eof_under_mutex(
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
