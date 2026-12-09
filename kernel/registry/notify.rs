//! `ZwNotifyChangeKey`: telling a driver that a key has changed.
//!
//! The registry lives in memory and changes there: drivers and NK set
//! and delete values and make and delete keys. A driver that watches a
//! key (`nk_registry::notify`) is told once, by the change that meets its
//! watch; the watch ends when the handle it was made through is closed.
//! For asynchronous kernel-mode watches (`PostAsyncKernel`), Windows
//! signals the event and queues the caller's work item without storing
//! or asynchronously writing `IoStatusBlock` (drivers like `ntfs.sys`
//! pass a stack-allocated `IO_STATUS_BLOCK` and return on
//! `STATUS_PENDING`). Synchronous watches (`asynchronous == 0`) write
//! `IoStatusBlock` before returning.

#![allow(non_snake_case)]

use super::{HIVE, key_of};
use crate::executive::work;
use crate::kcore::seh::{DriverCall, DriverFn, Guard};
use crate::kcore::{Rank, SpinLock};
use crate::memory::pool::{self, PoolArc};
use crate::object::{handle, object};
use crate::syscall::capture::{
    DeferredUserOut, KernelOnlyPtr, Requestor, UserOut, UserOutBuf, UserVa,
};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, Ordering};
use nk_ntabi::io::IO_STATUS_BLOCK;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::{
    NTSTATUS, NtResult, NtSuccess, STATUS_ACCESS_VIOLATION, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_KEY_DELETED, STATUS_NOTIFY_CLEANUP, STATUS_NOTIFY_ENUM_DIR,
    STATUS_PENDING,
};
use nk_registry::notify::{self, Watch, Watches};
use nk_registry::{Hive, KeyId};

const TAG_HIVE_NOTIFY: u32 = u32::from_le_bytes(*b"CmHn");
const TAG_SYNC_NOTIFY: u32 = u32::from_le_bytes(*b"CmSn");

/// Heap-allocated synchronous watch state shared between `WATCHES` and the
/// waiting thread so early termination of the waiter can never leave `WATCHES`
/// holding a dangling stack `KEVENT` pointer.
struct SyncNotify {
    ev: core::pin::Pin<alloc::boxed::Box<crate::kcore::Event>>,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): one-shot completion status handoff from notifier to waiter
    status: AtomicI32,
}

impl SyncNotify {
    fn try_new() -> Result<PoolArc<Self>, NTSTATUS> {
        let ev = crate::kcore::Event::try_boxed(crate::kcore::EventKind::Notification, false)?;
        PoolArc::try_new(
            TAG_SYNC_NOTIFY,
            Self {
                ev,
                status: AtomicI32::new(STATUS_PENDING),
            },
        )
    }
}

/// How a watcher is told: each part may be absent (0 / None).
///
/// # Invariants
/// - When `work_item != 0`, it was exposed from a caller-owned kernel
///   `WORK_QUEUE_ITEM` pointer kept alive until the watch is signalled, and
///   `queue` is a validated `WORK_QUEUE_TYPE`.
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
    sync: Option<PoolArc<SyncNotify>>,
}

impl Telling {
    /// Tell one watcher with `status`.
    fn tell(self, status: NTSTATUS) {
        if let Some(ref sync) = self.sync {
            sync.status.store(status, Ordering::Release);
        }
        if let Some(deferred_iosb) = self.status_block {
            let iosb = IO_STATUS_BLOCK {
                Status: status,
                Information: 0,
            };
            deferred_iosb.complete_iosb(iosb).ok();
        }
        if let Some(ref event) = self.event {
            crate::object::event::signal_event_ref(event);
        }
        if let Some(ref sync) = self.sync {
            sync.ev.as_ref().set();
        }
        if self.work_item != 0 {
            // SAFETY: per `Telling` invariants, `work_item` is a live caller-owned
            // `WORK_QUEUE_ITEM` queued last after status/event publication with
            // validated `queue`.
            unsafe {
                work::queue_raw(
                    core::ptr::with_exposed_provenance_mut(self.work_item),
                    self.queue,
                );
            }
        }
    }
}

static WATCHES: SpinLock<Watches<Telling>> = SpinLock::new(Rank::TableLeaf, Watches::new());

/// The watches a change has met, taken out of the table, to be told
/// once the registry's lock is released.
#[must_use]
pub(super) struct Met(Option<Vec<Watch<Telling>>>);

impl Met {
    /// No watches met.
    pub(super) const fn empty() -> Self {
        Self(None)
    }

    /// Tell every watcher: the key changed.
    pub(super) fn tell(self) {
        tell_all(self.0, STATUS_NOTIFY_ENUM_DIR);
    }
}

/// Tell each of `watches` with `status`.
fn tell_all(watches: Option<Vec<Watch<Telling>>>, status: NTSTATUS) {
    for watch in watches.into_iter().flatten() {
        watch.what.tell(status);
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

/// The key object with address `owner` is going: the watches made through it
/// end, each told `STATUS_NOTIFY_CLEANUP`.
pub(super) fn closed(owner: usize) {
    let ended = WATCHES.lock().closed(owner);
    if let Some(ended) = ended {
        tell_all(Some(ended), STATUS_NOTIFY_CLEANUP);
        return;
    }
    // Zero-allocation fallback on OOM so a closing key handle never leaks watches.
    loop {
        let next = WATCHES.lock().remove_first(|w| w.owner == owner);
        let Some(watch) = next else {
            break;
        };
        watch.what.tell(STATUS_NOTIFY_CLEANUP);
    }
}

/// Register `watch` on `key` if `key` is still live under `HIVE.read()` ->
/// `WATCHES.lock()` (matching `changed()` lock order), dropping any rejected
/// `Watch` strictly outside `WATCHES` so object teardown never runs at
/// `DISPATCH_LEVEL`.
fn register_watch(key: KeyId, watch: Watch<Telling>) -> Result<(), NTSTATUS> {
    let reg_res = {
        let hive = HIVE.read();
        if !hive.is_live(key) {
            Err((STATUS_KEY_DELETED, Some(watch)))
        } else {
            WATCHES
                .lock()
                .add(watch)
                .map_err(|rejected| (STATUS_INSUFFICIENT_RESOURCES, Some(rejected)))
        }
    };
    match reg_res {
        Ok(()) => Ok(()),
        Err((st, rejected)) => {
            drop(rejected);
            Err(st)
        }
    }
}

/// `CmRegisterMachineHiveLoadedNotification`: register for notification when a
/// machine hive (e.g. `SYSTEM`, `SOFTWARE`) is loaded. Currently invokes the
/// driver callback immediately through SEH (`DriverCall`).
///
/// # Safety
/// `callback` is a valid callable routine; `hive_name` is a readable
/// `UNICODE_STRING`; `handle_out` is writable.
pub(crate) unsafe extern "C" fn CmRegisterMachineHiveLoadedNotification(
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
    let Ok(cookie) = pool::PoolBlock::try_alloc_zeroed(size_of::<u64>(), TAG_HIVE_NOTIFY) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    struct UnwindCookie {
        cookie: core::cell::Cell<Option<pool::PoolBlock>>,
        handle_out: *mut *mut c_void,
    }
    impl Drop for UnwindCookie {
        fn drop(&mut self) {
            if let Some(block) = self.cookie.take() {
                // SAFETY: callback unwound before returning; clear caller output handle.
                unsafe { self.handle_out.write_unaligned(core::ptr::null_mut()) };
                drop(block);
            }
        }
    }
    let cb: DriverFn<unsafe extern "C" fn(*mut c_void)> = DriverFn::some(callback);
    // SAFETY: per the contract; `handle_out` is writable before invoking `cb`.
    unsafe { handle_out.write_unaligned(cookie.as_ptr().cast_mut().cast()) };
    crate::kcore::seh::drop_on_unwind(
        UnwindCookie {
            cookie: core::cell::Cell::new(Some(cookie)),
            handle_out,
        },
        |guard| {
            // SAFETY: `cb` is a valid caller callback invoked through SEH;
            // `guard` frees `cookie` and clears `*handle_out` on unwind.
            unsafe {
                let _ = cb.call((context,), &Guard::Nothing);
            }
            if let Some(block) = guard.cookie.take() {
                let _ = block.into_raw();
            }
        },
    );
    nk_ntabi::status::STATUS_SUCCESS
}

/// `CmUnregisterMachineHiveLoadedNotification`: release a registration handle
/// returned by [`CmRegisterMachineHiveLoadedNotification`].
///
/// # Safety
/// `handle` is null or was returned by
/// `CmRegisterMachineHiveLoadedNotification` and has not been unregistered.
pub(crate) unsafe extern "C" fn CmUnregisterMachineHiveLoadedNotification(handle: *mut c_void) {
    // SAFETY: per the contract.
    drop(unsafe { pool::PoolBlock::adopt(handle.cast()) });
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
    buffer: UserOutBuf<'_>,
    _buffer_size: u32,
    asynchronous: u8,
) -> NtResult {
    buffer.ignore("NtNotifyChangeKey ignores the legacy buffer parameter per WDK");
    // Held to the end of the call: longer than any lock.
    let held = key_of::<super::KeyNotify>(rq, key_handle)?;
    if !notify::filter_is_legal(filter) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let event = if event.is_null() {
        None
    } else {
        // The watch's reference from here: dropped automatically when
        // `Telling` completes or fails to register.
        let ev = handle::lookup::<KEVENT, crate::object::object::EventModifyState>(event, rq)?
            .into_inner();
        Some(ev)
    };
    // Validate UserMode `IoStatusBlock` up front so invalid/null pointers fail
    // with `STATUS_ACCESS_VIOLATION` before blocking or registering a watch.
    enum NotifyIosb<'a> {
        User(DeferredUserOut<IO_STATUS_BLOCK>),
        Kernel(UserOut<'a, IO_STATUS_BLOCK>),
    }
    let iosb_target = if rq.is_user() {
        if status_block.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        let deferred = crate::process::process::CurrentProcess::get()
            .and_then(|cp| status_block.defer(&cp))
            .ok_or(STATUS_ACCESS_VIOLATION)?;
        NotifyIosb::User(deferred)
    } else {
        NotifyIosb::Kernel(status_block)
    };
    if asynchronous == 0 {
        let sync = SyncNotify::try_new()?;
        if let Some(ref ev) = event {
            crate::object::event::reset_event_ref(ev);
        }
        let watch = Watch {
            key: held.key().index(),
            owner: held.owner_id(),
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
        register_watch(held.key(), watch)?;
        let wait_st = sync.ev.as_ref().wait_as(None, rq.mode(), false);
        let final_status = sync.status.load(Ordering::Acquire);
        let final_status = if final_status == STATUS_PENDING {
            // Early wakeup (e.g. thread termination): unlink our watch so it
            // does not leak in `WATCHES` holding `ObRef<KEVENT>`.
            let orphaned = WATCHES.lock().remove_first(|w| {
                w.what
                    .sync
                    .as_ref()
                    .is_some_and(|s| PoolArc::ptr_eq(s, &sync))
            });
            drop(orphaned);
            let after = sync.status.load(Ordering::Acquire);
            if after == STATUS_PENDING && wait_st != 0 {
                wait_st as NTSTATUS
            } else {
                after
            }
        } else {
            final_status
        };
        let iosb = IO_STATUS_BLOCK {
            Status: final_status,
            Information: 0,
        };
        match iosb_target {
            NotifyIosb::User(deferred) => deferred.complete_iosb(iosb)?,
            NotifyIosb::Kernel(sb) if !sb.is_null() => sb.write_iosb(iosb)?,
            NotifyIosb::Kernel(_) => {}
        }
        return NtSuccess::from_status(final_status);
    }
    let user_iosb = match iosb_target {
        NotifyIosb::User(deferred) => Some(deferred),
        NotifyIosb::Kernel(_) => None,
    };
    // On Windows (`CM_ASYNC_KERNEL_POST_BLOCK` / `PostAsyncKernel`),
    // asynchronous kernel-mode `ZwNotifyChangeKey` never stores or
    // asynchronously writes `IoStatusBlock` — callers such as `ntfs.sys`
    // pass a stack-local `IO_STATUS_BLOCK` and return on `STATUS_PENDING`.
    // Conversely, user-mode async callers pass an APC routine rather than a
    // kernel `WORK_QUEUE_ITEM`.
    let async_work_item = work_item
        .as_kernel_ptr()
        .map_or(0, |p| p.expose_provenance());
    let queue_u32 = if async_work_item != 0 {
        // Validate `WORK_QUEUE_TYPE` up front so an invalid queue fails cleanly
        // here rather than bugchecking later on an unrelated mutating thread.
        u32::try_from(queue.addr())
            .ok()
            .filter(|&q| nk_ntabi::ex::work_queue(q).is_some())
            .ok_or(STATUS_INVALID_PARAMETER)?
    } else {
        0
    };
    if let Some(ref ev) = event {
        crate::object::event::reset_event_ref(ev);
    }
    let watch = Watch {
        key: held.key().index(),
        owner: held.owner_id(),
        filter,
        subtree: watch_tree != 0,
        what: Telling {
            status_block: user_iosb,
            event,
            work_item: async_work_item,
            queue: queue_u32,
            sync: None,
        },
    };
    register_watch(held.key(), watch)?;
    Ok(NtSuccess::PENDING)
}

#[cfg(feature = "selftest")]
/// For the self-tests: how many watches there are.
pub(crate) fn watches() -> usize {
    WATCHES.lock().count()
}
