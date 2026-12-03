//! `ZwNotifyChangeKey`: telling a driver that a key has changed.
//!
//! The registry lives in memory and changes there: drivers and NK set
//! and delete values and make and delete keys. A driver that watches a
//! key (`nk_cm::notify`) is told once, by the change that meets its
//! watch; the watch ends when the handle it was made through is closed.
//! For asynchronous kernel-mode watches (`PostAsyncKernel`), Windows
//! signals the event and queues the caller's work item without storing
//! or asynchronously writing `IoStatusBlock` (drivers like `ntfs.sys`
//! pass a stack-allocated `IO_STATUS_BLOCK` and return on
//! `STATUS_PENDING`). Synchronous watches (`asynchronous == 0`) write
//! `IoStatusBlock` before returning.

#![allow(non_snake_case)]

use super::key_of;
use crate::ex::work;
use crate::ke::{Rank, SpinLock, wait};
use crate::ob::{handle, object};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, Ordering};
use nk_cm::notify::{self, Watch, Watches};
use nk_cm::{Hive, KeyId};
use nk_ntabi::io::IO_STATUS_BLOCK;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOTIFY_CLEANUP,
    STATUS_NOTIFY_ENUM_DIR, STATUS_PENDING,
};

/// Heap-allocated synchronous watch state shared between `WATCHES` and the
/// waiting thread so early termination of the waiter can never leave `WATCHES`
/// holding a dangling stack `KEVENT` pointer.
struct SyncNotify {
    ev: UnsafeCell<KEVENT>,
    status: AtomicI32,
}

// SAFETY: `KEVENT` synchronization is mediated by the kernel dispatcher lock.
unsafe impl Sync for SyncNotify {}
// SAFETY: `SyncNotify` may be signaled and dropped from any thread.
unsafe impl Send for SyncNotify {}

impl SyncNotify {
    fn new() -> Arc<Self> {
        // SAFETY: `KEVENT` is a POD struct initialized immediately below.
        let ev = unsafe { core::mem::zeroed() };
        let s = Arc::new(Self {
            ev: UnsafeCell::new(ev),
            status: AtomicI32::new(STATUS_PENDING),
        });
        // SAFETY: freshly allocated `KEVENT` before sharing.
        unsafe { wait::KeInitializeEvent(s.ev.get(), 0, 0) };
        s
    }
}

/// How a watcher is told: each part may be absent (0 / None).
struct Telling {
    /// The caller's `IO_STATUS_BLOCK` (for async user watches).
    status_block: usize,
    /// Referenced owning `EPROCESS` for `status_block` so `tell` attaches to
    /// the watcher's address space before writing a user-mode `IO_STATUS_BLOCK`.
    process: usize,
    /// The caller's event, an object referenced for the watch.
    event: usize,
    /// The caller's `WORK_QUEUE_ITEM`, and the queue it goes on.
    work_item: usize,
    queue: u32,
    /// Heap-allocated `KEVENT` and status slot for synchronous watches
    /// (`asynchronous == 0`).
    sync: Option<Arc<SyncNotify>>,
}

static WATCHES: SpinLock<Watches<Telling>> = SpinLock::new(Rank::TableLeaf, Watches::new());

/// The watches a change has met, taken out of the table, to be told
/// once the registry's lock is released.
#[must_use]
pub(super) struct Met(Option<Vec<Watch<Telling>>>);

impl Met {
    /// Tell every watcher: the key changed.
    pub(super) fn tell(self) {
        tell_all(self.0, STATUS_NOTIFY_ENUM_DIR);
    }
}

/// Tell each of `watches` with `status`.
fn tell_all(watches: Option<Vec<Watch<Telling>>>, status: NTSTATUS) {
    for watch in watches.into_iter().flatten() {
        // SAFETY: what the watcher gave when it made the watch, which
        // by the routine's contract stays valid until it is told.
        unsafe { tell(watch.what, status) };
    }
}

/// Tell one watcher.
///
/// # Safety
/// The parts of `telling` are what `ZwNotifyChangeKey` was given, still
/// valid, and the event is referenced.
unsafe fn tell(telling: Telling, status: NTSTATUS) {
    // SAFETY: per the contract. The work item and sync event are signalled
    // last: their waiters may free the rest.
    unsafe {
        if let Some(ref sync) = telling.sync {
            sync.status.store(status, Ordering::Release);
        }
        if telling.status_block != 0 {
            let iosb = IO_STATUS_BLOCK {
                Status: status,
                Information: 0,
            };
            let ptr =
                core::ptr::with_exposed_provenance_mut::<IO_STATUS_BLOCK>(telling.status_block);
            if telling.process != 0 {
                let proc_ptr = core::ptr::with_exposed_provenance_mut::<u8>(telling.process);
                if crate::ps::process::PsGetCurrentProcess().cast::<u8>() == proc_ptr {
                    let _ = crate::svc::capture::write_iosb(ptr, iosb, nk_ntabi::io::USER_MODE);
                } else {
                    let mut apc = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::zeroed();
                    crate::ps::process::KeStackAttachProcess(proc_ptr.cast(), apc.as_mut_ptr());
                    let _ = crate::svc::capture::write_iosb(ptr, iosb, nk_ntabi::io::USER_MODE);
                    crate::ps::process::KeUnstackDetachProcess(apc.as_mut_ptr());
                }
                object::dereference(proc_ptr);
            } else {
                let _ = crate::svc::capture::write_iosb(ptr, iosb, nk_ntabi::io::USER_MODE);
            }
        } else if telling.process != 0 {
            let proc_ptr = core::ptr::with_exposed_provenance_mut::<u8>(telling.process);
            object::dereference(proc_ptr);
        }
        if telling.event != 0 {
            let event = core::ptr::with_exposed_provenance_mut::<u8>(telling.event);
            wait::KeSetEvent(event.cast(), 0, 0);
            object::dereference(event);
        }
        if let Some(ref sync) = telling.sync {
            wait::KeSetEvent(sync.ev.get(), 0, 0);
        }
        if telling.work_item != 0 {
            work::ExQueueWorkItem(
                core::ptr::with_exposed_provenance_mut(telling.work_item),
                telling.queue,
            );
        }
    }
}

/// Note a change of the kinds `change` to `key`: the watches it meets.
/// Called with the registry's lock held, after the change; the caller
/// tells them once it has released that lock.
///
/// Without memory to list the keys above, or the watches met, nobody
/// is told and the watches stay.
pub(super) fn changed(hive: &Hive, key: KeyId, change: u32) -> Met {
    let mut watches = WATCHES.lock();
    if watches.count() == 0 {
        return Met(None);
    }
    // The key, the key it is a subkey of, and so on up to the root,
    // which is its own parent.
    let mut chain = Vec::new();
    let mut at = key;
    loop {
        if chain.try_reserve(1).is_err() {
            return Met(None);
        }
        chain.push(at.index());
        match hive.parent(at) {
            Ok(parent) if parent != at => at = parent,
            _ => break,
        }
    }
    Met(watches.changed(&chain, change))
}

/// The key object `body` is going: the watches made through it end,
/// each told `STATUS_NOTIFY_CLEANUP`.
pub(super) fn closed(body: *mut c_void) {
    let ended = WATCHES.lock().closed(body.addr());
    tell_all(ended, STATUS_NOTIFY_CLEANUP);
}

/// `CmRegisterMachineHiveLoadedNotification`: register for notification when a
/// machine hive (e.g. `SYSTEM`, `SOFTWARE`) is loaded. NK's in-memory registry
/// hives are already loaded at boot, so the callback is invoked immediately.
///
/// # Safety
/// `callback` is a valid callable routine; `hive_name` is a readable
/// `UNICODE_STRING`; `handle_out` is writable.
pub unsafe extern "C" fn CmRegisterMachineHiveLoadedNotification(
    callback: Option<unsafe extern "C" fn(*mut c_void)>,
    context: *mut c_void,
    hive_name: *const nk_ntabi::io::UNICODE_STRING,
    handle_out: *mut *mut c_void,
) -> NTSTATUS {
    let Some(callback) = callback else {
        return STATUS_INVALID_PARAMETER;
    };
    if hive_name.is_null() || handle_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let cookie = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(0u64));
    // SAFETY: per the contract.
    unsafe {
        handle_out.write_unaligned(cookie.cast());
        callback(context);
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `CmUnregisterMachineHiveLoadedNotification`: release a registration handle
/// returned by [`CmRegisterMachineHiveLoadedNotification`].
///
/// # Safety
/// `handle` is null or was returned by
/// `CmRegisterMachineHiveLoadedNotification` and has not been unregistered.
pub unsafe extern "C" fn CmUnregisterMachineHiveLoadedNotification(handle: *mut c_void) {
    if !handle.is_null() {
        // SAFETY: per the contract.
        drop(unsafe { alloc::boxed::Box::from_raw(handle.cast::<u64>()) });
    }
}

/// [`ZwNotifyChangeKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwnotifychangekey):
/// ask to be told of the next change to a key, or to the keys below it
/// too.
///
/// For asynchronous kernel-mode callers (`PreviousMode == KernelMode`
/// and `asynchronous != 0`, matching Windows `PostAsyncKernel`), the
/// routine returns `STATUS_PENDING` and does **not** retain or
/// asynchronously write `status_block`; when a matching change occurs
/// or the handle is closed, `event` is signalled and `work_item` is
/// queued on `queue`. Synchronous calls (`asynchronous == 0`) block
/// until signalled and write `status_block` before returning.
///
/// The changes seen are those made through `ZwSetValueKey`,
/// `ZwDeleteValueKey` (last set), `ZwCreateKey` and `ZwDeleteKey` (a
/// name, at the key above) and by NK itself. No buffer of changes is
/// filled, as Windows fills none.
///
/// | Refusal | Status |
/// | --- | --- |
/// | a filter of no change, or of unknown ones | `STATUS_INVALID_PARAMETER` |
/// | a handle that is not a key's, or an event handle that is not an event's | what the handle look-up says |
/// | no memory | `STATUS_INSUFFICIENT_RESOURCES` |
///
/// # Safety
/// `work_item` is null or stays valid until the watcher is told; for
/// synchronous or user-mode calls `status_block` is null or writable.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtNotifyChangeKey(
    key_handle: Handle,
    event: Handle,
    work_item: *mut c_void,
    queue: *mut c_void,
    status_block: *mut IO_STATUS_BLOCK,
    filter: u32,
    watch_tree: u8,
    _buffer: *mut c_void,
    _buffer_size: u32,
    asynchronous: u8,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let handle_mode = crate::svc::capture::handle_mode(mode);
    // Held to the end of the call: longer than any lock.
    let held = match key_of(key_handle, super::KEY_NOTIFY) {
        Ok(held) => held,
        Err(status) => return status,
    };
    if !notify::filter_is_legal(filter) {
        return STATUS_INVALID_PARAMETER;
    }
    let event = if event.is_null() {
        core::ptr::null_mut()
    } else {
        match handle::reference_for(
            event.as_u64(),
            Some(&raw const object::EVENT_TYPE),
            0x2,
            handle_mode,
        ) {
            // The watch's reference from here: given up when it fires
            // or goes.
            Ok((body, _)) => body.into_raw(),
            Err(status) => return status,
        }
    };
    if asynchronous == 0 {
        let sync = SyncNotify::new();
        let watch = Watch {
            key: held.key().index(),
            owner: held.body().addr(),
            filter,
            subtree: watch_tree != 0,
            what: Telling {
                status_block: 0,
                process: 0,
                event: event.expose_provenance(),
                work_item: 0,
                queue: 0,
                sync: Some(sync.clone()),
            },
        };
        if WATCHES.lock().add(watch).is_err() {
            if !event.is_null() {
                // SAFETY: the reference taken above.
                unsafe { object::dereference(event) };
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        // SAFETY: `sync` is heap-allocated and kept alive by `Arc` even if
        // `wait_as` returns early on thread termination before `tell` fires.
        let wait_st = unsafe { wait::wait_as(Some(sync.ev.get().cast()), None, mode, false) };
        let final_status = sync.status.load(Ordering::Acquire);
        let final_status = if final_status == STATUS_PENDING && wait_st != 0 {
            wait_st as NTSTATUS
        } else {
            final_status
        };
        if !status_block.is_null() {
            let iosb = IO_STATUS_BLOCK {
                Status: final_status,
                Information: 0,
            };
            // SAFETY: per the contract; fault-protected for `UserMode`.
            if let Err(fault) = unsafe { crate::svc::capture::write_iosb(status_block, iosb, mode) }
            {
                return fault;
            }
        }
        return final_status;
    }
    // On Windows (`CM_ASYNC_KERNEL_POST_BLOCK` / `PostAsyncKernel`),
    // asynchronous kernel-mode `ZwNotifyChangeKey` never stores or
    // asynchronously writes `IoStatusBlock` — callers such as `ntfs.sys`
    // pass a stack-local `IO_STATUS_BLOCK` and return on `STATUS_PENDING`.
    // Conversely, user-mode async callers pass an APC routine rather than a
    // kernel `WORK_QUEUE_ITEM`.
    let is_user = crate::svc::capture::is_user(mode);
    let async_status_block = if is_user {
        status_block.expose_provenance()
    } else {
        0
    };
    let async_work_item = if is_user {
        0
    } else {
        work_item.expose_provenance()
    };
    let async_process = if is_user && !status_block.is_null() {
        let p = crate::ps::process::PsGetCurrentProcess().cast::<u8>();
        // SAFETY: `p` is the live calling `EPROCESS`; reference is released by `tell` or error path.
        unsafe { object::reference(p) };
        p.expose_provenance()
    } else {
        0
    };
    let watch = Watch {
        key: held.key().index(),
        owner: held.body().addr(),
        filter,
        subtree: watch_tree != 0,
        what: Telling {
            status_block: async_status_block,
            process: async_process,
            event: event.expose_provenance(),
            work_item: async_work_item,
            // A `WORK_QUEUE_TYPE`, passed in a pointer's place.
            queue: queue.addr() as u32,
            sync: None,
        },
    };
    let added = WATCHES.lock().add(watch);
    match added {
        Ok(()) => STATUS_PENDING,
        Err(_) => {
            if !event.is_null() {
                // SAFETY: the reference taken above.
                unsafe { object::dereference(event) };
            }
            if async_process != 0 {
                // SAFETY: the process reference taken above.
                unsafe {
                    object::dereference(core::ptr::with_exposed_provenance_mut(async_process));
                }
            }
            STATUS_INSUFFICIENT_RESOURCES
        }
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests: how many watches there are.
pub fn watches() -> usize {
    WATCHES.lock().count()
}

pub use crate::svc::zw::ZwNotifyChangeKey;
