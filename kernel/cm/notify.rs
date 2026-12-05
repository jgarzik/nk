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
use crate::svc::capture::{DeferredUserOut, KernelOnlyPtr, Requestor, UserOut, UserOutBuf, UserVa};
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
    // ATOMIC(protocol(Lock-Free Publication and Claims)): one-shot completion status handoff from notifier to waiter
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
    /// Deferred user-mode `IO_STATUS_BLOCK` bound to the owning process.
    status_block: Option<DeferredUserOut<IO_STATUS_BLOCK>>,
    /// The caller's event, an object referenced for the watch.
    event: Option<object::ObRef<KEVENT>>,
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
        if let Some(deferred_iosb) = telling.status_block {
            let iosb = IO_STATUS_BLOCK {
                Status: status,
                Information: 0,
            };
            let _ = deferred_iosb.complete_iosb(iosb);
        }
        if let Some(ref event) = telling.event {
            wait::KeSetEvent(event.as_ptr(), 0, 0);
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
    // SAFETY: per the contract; driver callback runs under `seh::call` with no
    // live NK RAII guards or `Drop` locals (`cookie` is already owned by caller).
    unsafe {
        handle_out.write_unaligned(cookie.cast());
        crate::ke::seh::call(
            callback as *const () as usize,
            [context.addr(), 0, 0, 0],
            &crate::ke::seh::Guard::Nothing,
        );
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
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_change_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    event: Handle,
    work_item: KernelOnlyPtr<nk_ntabi::ex::WORK_QUEUE_ITEM>,
    queue: UserVa,
    status_block: UserOut<'_, IO_STATUS_BLOCK>,
    filter: u32,
    watch_tree: u8,
    _buffer: UserOutBuf<'_>,
    _buffer_size: u32,
    asynchronous: u8,
) -> Result<NTSTATUS, NTSTATUS> {
    // Held to the end of the call: longer than any lock.
    let held = key_of::<super::KeyNotify>(rq, key_handle)?;
    if !notify::filter_is_legal(filter) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let event = if event.is_null() {
        None
    } else {
        // The watch's reference from here: dropped automatically when
        // `Telling` completes or fails to register.
        let ev =
            handle::lookup::<KEVENT, crate::ob::object::EventModifyState>(event, rq)?.into_inner();
        Some(ev)
    };
    if asynchronous == 0 {
        let sync = SyncNotify::new();
        let watch = Watch {
            key: held.key().index(),
            owner: held.body().addr(),
            filter,
            subtree: watch_tree != 0,
            what: Telling {
                status_block: None,
                event,
                work_item: 0,
                queue: 0,
                sync: Some(sync.clone()),
            },
        };
        // Bind the result before dropping any rejected `Watch` (`ObRef` + `Arc`)
        // so object dereferences never run while holding `WATCHES` at `DISPATCH_LEVEL`.
        let added = WATCHES.lock().add(watch);
        if added.is_err() {
            drop(added);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        // SAFETY: `sync` is heap-allocated and kept alive by `Arc` even if
        // `wait_as` returns early on thread termination before `tell` fires.
        let wait_st = unsafe { wait::wait_as(Some(sync.ev.get().cast()), None, rq.mode(), false) };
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
            status_block.write_iosb(iosb)?;
        }
        return Ok(final_status);
    }
    // On Windows (`CM_ASYNC_KERNEL_POST_BLOCK` / `PostAsyncKernel`),
    // asynchronous kernel-mode `ZwNotifyChangeKey` never stores or
    // asynchronously writes `IoStatusBlock` — callers such as `ntfs.sys`
    // pass a stack-local `IO_STATUS_BLOCK` and return on `STATUS_PENDING`.
    // Conversely, user-mode async callers pass an APC routine rather than a
    // kernel `WORK_QUEUE_ITEM`.
    let async_status_block = if rq.is_user() && !status_block.is_null() {
        let p = crate::ps::process::PsGetCurrentProcess();
        // SAFETY: `p` is the live calling `EPROCESS`.
        let proc_ref = unsafe { object::ObRef::new_typed(p) };
        status_block.defer(proc_ref)
    } else {
        None
    };
    let async_work_item = work_item
        .as_kernel_ptr()
        .map_or(0, |p| p.expose_provenance());
    let watch = Watch {
        key: held.key().index(),
        owner: held.body().addr(),
        filter,
        subtree: watch_tree != 0,
        what: Telling {
            status_block: async_status_block,
            event,
            work_item: async_work_item,
            // A `WORK_QUEUE_TYPE`, passed in a pointer's place.
            queue: queue.addr() as u32,
            sync: None,
        },
    };
    // Drop the `WATCHES` spinlock guard before dropping any rejected `Watch`
    // (`ObRef<KEVENT>`, `DeferredUserOut`, `Arc`) so object deletion never runs
    // at `DISPATCH_LEVEL` under `Rank::TableLeaf`.
    let added = WATCHES.lock().add(watch);
    match added {
        Ok(()) => Ok(STATUS_PENDING),
        Err(rejected) => {
            drop(rejected);
            Err(STATUS_INSUFFICIENT_RESOURCES)
        }
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests: how many watches there are.
pub fn watches() -> usize {
    WATCHES.lock().count()
}
