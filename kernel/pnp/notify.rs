//! Plug and Play notifications: a driver registers a callback for a
//! category of events (`IoRegisterPlugPlayNotification`) and is called
//! when one happens.
//!
//! The events NK produces are the arrival and the removal of a device
//! interface (`super::interface`), target-device removal
//! (`GUID_TARGET_DEVICE_REMOVE_COMPLETE` on device removal / surprise
//! removal), and the custom events drivers report for a device
//! (`IoReportTargetDeviceChangeAsynchronous`), which go to the
//! registrations for that device's changes. A registration for a
//! hardware profile change is kept and never called: NK has one
//! hardware profile.
//!
//! A callback is called at `PASSIVE_LEVEL` with no lock held. Async
//! interface arrival/removal and target-device removal notifications are
//! drained in strict FIFO order from a single serialized dispatch queue
//! (avoiding lock inversions while preserving event ordering and
//! preventing concurrent execution of one registration across workers);
//! `PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES` still
//! notifies synchronously before `IoRegisterPlugPlayNotification`
//! returns. While a callback runs, the registration counts as in use,
//! and taking it back waits for that to end.

#![allow(non_snake_case)]

use crate::kcore::seh::{self, Guard};
use crate::kcore::{Rank, SpinLock};
use crate::memory::pool;
use crate::object::object;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::{DRIVER_OBJECT, UNICODE_STRING};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;
use nk_pnp::notify::{Finished, Registrations, ReleasedRefs, Spec, Unregistered};

static REGISTRATIONS: SpinLock<Registrations<object::ObRef<KEVENT>>> =
    SpinLock::new(Rank::PnpNotifyRegistrations, Registrations::new());

/// Release the object references held by a removed registration, outside
/// `REGISTRATIONS`.
///
/// # Safety
/// `refs.driver` and (when nonzero) `refs.target` are the registration's own
/// references.
unsafe fn release_refs(refs: ReleasedRefs) {
    if refs.target != 0 {
        // SAFETY: registration owns one live OB reference to `refs.target`.
        drop(unsafe { object::ObRef::adopt(refs.target as *mut u8) });
    }
    // SAFETY: registration owns one live OB reference to `refs.driver`.
    drop(unsafe { object::ObRef::adopt(refs.driver as *mut u8) });
}

/// Drop one active callback invocation on `id` by thread `me`, finalizing any
/// deferred self-unregistration or external unregister waiter outside
/// `REGISTRATIONS`.
fn finish_call(id: u64, me: usize) {
    let outcome = REGISTRATIONS.lock().finish_call(id, me);
    if let Finished::Removed { refs, waiter } = outcome {
        // Release the driver/target OB references BEFORE waking any external
        // unregisterer so `IoUnregisterPlugPlayNotificationEx` observes the
        // references already dropped when it returns.
        // SAFETY: `refs` are the removed registration's own OB references.
        unsafe { release_refs(refs) };
        if let Some(ev) = waiter {
            crate::object::event::signal_event_ref(&ev);
        }
    }
}

/// SEH unwind cleanup for [`call`] when a driver callback raises an exception.
///
/// # Safety
/// `context` points to a `(u64, usize)` (`(id, thread_addr)`) on the frame of
/// [`call`] that is currently unwinding.
unsafe fn undo_call(context: *mut c_void) {
    // SAFETY: `context` points to the unwinding frame's `(id, me)` tuple.
    let (id, me) = unsafe { *context.cast::<(u64, usize)>() };
    finish_call(id, me);
}

/// Call `callback(structure, context)` for the registration `id` of `category`,
/// if it is still registered, returning the callback's `NTSTATUS` (or
/// `STATUS_SUCCESS` if the registration was removed before invocation).
fn call(id: u64, category: u32, structure_addr: usize) -> NTSTATUS {
    let me = crate::kcore::pcr::current_thread() as usize;
    let Some(active) = REGISTRATIONS.lock().begin_call(id, category, me) else {
        return STATUS_SUCCESS;
    };
    let mut unwind_ctx = (id, me);
    let guard = Guard::Undo {
        undo: undo_call,
        context: (&raw mut unwind_ctx).cast(),
    };
    // SAFETY: a driver's notification callback, registered for this
    // category, called at `PASSIVE_LEVEL` with the structure of that
    // category and the driver's context; `Guard::Undo` releases `calls`
    // if the callback unwinds via SEH.
    let raw = unsafe {
        seh::call(
            active.callback,
            [structure_addr, active.context, 0, 0],
            &guard,
        )
    };
    finish_call(id, me);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Windows ABI returns 32-bit NTSTATUS in the low 32 bits of the return register"
    )]
    {
        (raw as u32).cast_signed()
    }
}

/// Tell `ids` that the interface `link` of `class` arrived or went.
fn tell(ids: &[u64], class: &[u8; 16], link: &str, arrived: bool) {
    if ids.is_empty() {
        return;
    }
    crate::kcore::irql::expect_passive("a Plug and Play notification");
    // The structure and the name are the callbacks' to read during the
    // call: in the pool, reached by pointer only.
    let mut name: Vec<u16> = link.encode_utf16().chain([0]).collect();
    let Ok(max_len) = u16::try_from(name.len() * 2) else {
        return;
    };
    let str_len = max_len.saturating_sub(2);
    let bytes = size_of::<DEVICE_INTERFACE_CHANGE_NOTIFICATION>() + size_of::<UNICODE_STRING>();
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(bytes, super::TAG) else {
        return;
    };
    let structure = block
        .as_mut_ptr()
        .cast::<DEVICE_INTERFACE_CHANGE_NOTIFICATION>();
    let string = structure.wrapping_add(1).cast::<UNICODE_STRING>();
    // SAFETY: `string` lies inside the fresh zeroed pool block behind `structure`;
    // `name` outlives the synchronous callbacks below.
    unsafe {
        string.write(UNICODE_STRING {
            Length: str_len,
            MaximumLength: max_len,
            Buffer: name.as_mut_ptr(),
        });
    }
    // SAFETY: `structure` is a fresh zeroed block sized for `DEVICE_INTERFACE_CHANGE_NOTIFICATION`.
    unsafe {
        structure.write(DEVICE_INTERFACE_CHANGE_NOTIFICATION {
            Version: 1,
            Size: u16::try_from(size_of::<DEVICE_INTERFACE_CHANGE_NOTIFICATION>())
                .unwrap_or(u16::MAX),
            Event: if arrived {
                GUID_DEVICE_INTERFACE_ARRIVAL
            } else {
                GUID_DEVICE_INTERFACE_REMOVAL
            },
            InterfaceClassGuid: *class,
            SymbolicLinkName: string,
        });
    }
    crate::kcore::seh::drop_on_unwind((name, block), |(_name, _block)| {
        for &id in ids {
            let _ = call(id, EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE, structure.addr());
        }
    });
}

/// One queued asynchronous PnP notification delivered in strict FIFO order.
enum NotifyEvent {
    Interface {
        ids: Vec<u64>,
        class: [u8; 16],
        link: String,
        arrived: bool,
    },
    TargetRemoval {
        targets: Vec<(u64, usize)>,
    },
}

struct DispatchQueue {
    events: VecDeque<NotifyEvent>,
    running: bool,
    /// Waiter events parked in [`wait_idle`] until `events` is empty and
    /// `running` transitions back to `false`.
    waiters: Vec<object::ObRef<nk_ntabi::ke::KEVENT>>,
}

/// Serialized FIFO queue for async PnP notifications so arrival/removal
/// ordering is preserved and no two worker threads execute notifications
/// out of order or concurrently for one registration.
static DISPATCH_QUEUE: SpinLock<DispatchQueue> = SpinLock::new(
    Rank::PnpNotifyQueue,
    DispatchQueue {
        events: VecDeque::new(),
        running: false,
        waiters: Vec::new(),
    },
);

/// Write a `TARGET_DEVICE_REMOVAL_NOTIFICATION` for
/// `target = (registration_id, file_addr)` and `event` into `block`, returning
/// the raw pointer to pass to [`call`] after any `&mut PoolBlock` borrow ends.
fn write_target_removal_event(
    target: (u64, usize),
    event: [u8; 16],
    block: &mut pool::PoolBlock,
) -> *mut c_void {
    let (_, file) = target;
    let payload = TARGET_DEVICE_REMOVAL_NOTIFICATION {
        Version: 1,
        Size: u16::try_from(size_of::<TARGET_DEVICE_REMOVAL_NOTIFICATION>()).unwrap_or(u16::MAX),
        Event: event,
        FileObject: file as *mut _,
    };
    let notif = block
        .as_mut_ptr()
        .cast::<TARGET_DEVICE_REMOVAL_NOTIFICATION>();
    // SAFETY: `block` is uniquely owned and sized for `TARGET_DEVICE_REMOVAL_NOTIFICATION`.
    unsafe { notif.write(payload) };
    notif.cast()
}

/// Drain all queued PnP notification events sequentially on one worker thread.
///
/// # Safety
/// `parameter` is a boxed `WORK_QUEUE_ITEM` allocated by [`enqueue_event`].
unsafe extern "C" fn drain_queue(parameter: *mut c_void) {
    // SAFETY: created with `Box::into_raw` in `enqueue_event`.
    drop(unsafe { alloc::boxed::Box::from_raw(parameter.cast::<nk_ntabi::ex::WORK_QUEUE_ITEM>()) });
    loop {
        let (next, wake_waiters) = {
            let mut queue = DISPATCH_QUEUE.lock();
            match queue.events.pop_front() {
                Some(event) => (Some(event), Vec::new()),
                None => {
                    // Release backing capacity when empty so leak checks see none.
                    queue.events = VecDeque::new();
                    queue.running = false;
                    (None, core::mem::take(&mut queue.waiters))
                }
            }
        };
        if !wake_waiters.is_empty() {
            for ev in wake_waiters {
                crate::object::event::signal_event_ref(&ev);
            }
        }
        let Some(event) = next else {
            return;
        };
        match event {
            NotifyEvent::Interface {
                ids,
                class,
                link,
                arrived,
            } => {
                tell(&ids, &class, &link, arrived);
            }
            NotifyEvent::TargetRemoval { targets } => {
                if let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(
                    size_of::<TARGET_DEVICE_REMOVAL_NOTIFICATION>(),
                    super::TAG,
                ) {
                    for &target in &targets {
                        let ptr = write_target_removal_event(
                            target,
                            GUID_TARGET_DEVICE_REMOVE_COMPLETE,
                            &mut block,
                        );
                        let _ = call(target.0, EVENT_CATEGORY_TARGET_DEVICE_CHANGE, ptr.addr());
                    }
                }
            }
        }
    }
}

/// Push `event` onto the serialized FIFO notification queue and kick the
/// single worker drainer if none is active.
fn enqueue_event(event: NotifyEvent) {
    let start_worker = {
        let mut queue = DISPATCH_QUEUE.lock();
        queue.events.push_back(event);
        if queue.running {
            false
        } else {
            queue.running = true;
            true
        }
    };
    if start_worker {
        #[expect(
            clippy::disallowed_methods,
            reason = "WORK_QUEUE_ITEM initialized with WorkerRoutine and Parameter immediately below"
        )]
        // SAFETY: plain C struct initialised immediately below.
        let mut work =
            alloc::boxed::Box::new(unsafe { core::mem::zeroed::<nk_ntabi::ex::WORK_QUEUE_ITEM>() });
        work.WorkerRoutine = crate::kcore::seh::DriverFn::some(drain_queue);
        let item = alloc::boxed::Box::into_raw(work);
        // SAFETY: `item` is uniquely owned before queueing to the work queue.
        unsafe { (*item).Parameter = item.cast() };
        // SAFETY: `item` stays allocated until `drain_queue` frees it.
        unsafe { crate::executive::work::queue_raw(item, nk_ntabi::ex::DELAYED_WORK_QUEUE) };
    }
}

/// Wait until all queued async PnP notifications have been delivered.
/// Called at `PASSIVE_LEVEL` with no PnP lock held.
pub(crate) fn wait_idle() {
    loop {
        {
            let queue = DISPATCH_QUEUE.lock();
            if !queue.running && queue.events.is_empty() {
                return;
            }
        }
        let Some(ev) = crate::object::create_notification_event_ref() else {
            // SAFETY: relative fallback delay if event allocation fails.
            unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
            continue;
        };
        let parked = {
            let mut queue = DISPATCH_QUEUE.lock();
            if !queue.running && queue.events.is_empty() {
                false
            } else {
                queue.waiters.push(ev.clone());
                true
            }
        };
        if !parked {
            return;
        }
        crate::object::event::wait_event_ref(&ev);
    }
}

/// Notify every `EVENT_CATEGORY_TARGET_DEVICE_CHANGE` registration targeting
/// `pdo` that the device has been removed (`GUID_TARGET_DEVICE_REMOVE_COMPLETE`).
/// Delivered on the serialized notification queue so callers holding the PnP
/// engine mutex do not deadlock with callbacks that unregister or close handles.
pub(crate) fn device_removed(pdo: usize) {
    let targets = REGISTRATIONS
        .lock()
        .matching_target(EVENT_CATEGORY_TARGET_DEVICE_CHANGE, pdo);
    if targets.is_empty() {
        return;
    }
    enqueue_event(NotifyEvent::TargetRemoval { targets });
}

/// Target-device notification `(registration_id, file_object_addr)` batch
/// collected by [`query_remove`] for potential [`cancel_remove`] rollback.
pub(crate) type QueryRemoveBatch = Vec<(u64, usize)>;

/// Synchronously deliver `GUID_TARGET_DEVICE_QUERY_REMOVE` to every
/// `EVENT_CATEGORY_TARGET_DEVICE_CHANGE` registration targeting `pdo` at
/// `PASSIVE_LEVEL` (no spinlock held).
///
/// Subscribers may close open handles to `pdo` and return `STATUS_SUCCESS`, or
/// return a failing `NTSTATUS` to veto orderly removal/eject. On veto, returns
/// `Err((status, notified))` listing every subscriber that had already returned
/// success so the caller can deliver `GUID_TARGET_DEVICE_REMOVE_CANCELLED` to
/// them.
pub(crate) fn query_remove(pdo: usize) -> Result<QueryRemoveBatch, (NTSTATUS, QueryRemoveBatch)> {
    crate::kcore::irql::expect_passive("pnp::notify::query_remove");
    let targets = REGISTRATIONS
        .lock()
        .matching_target(EVENT_CATEGORY_TARGET_DEVICE_CHANGE, pdo);
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let Ok(block) = pool::PoolBlock::try_alloc_zeroed(
        size_of::<TARGET_DEVICE_REMOVAL_NOTIFICATION>(),
        super::TAG,
    ) else {
        return Err((STATUS_INSUFFICIENT_RESOURCES, Vec::new()));
    };
    let state = (
        targets,
        core::cell::RefCell::new(block),
        core::cell::RefCell::new(QueryRemoveBatch::new()),
    );
    seh::drop_on_unwind(state, |(targets, block, notified)| {
        let mut veto: Option<NTSTATUS> = None;
        for &target in targets.iter() {
            let ptr = write_target_removal_event(
                target,
                GUID_TARGET_DEVICE_QUERY_REMOVE,
                &mut block.borrow_mut(),
            );
            let st = call(target.0, EVENT_CATEGORY_TARGET_DEVICE_CHANGE, ptr.addr());
            if !nt_success(st) {
                veto = Some(st);
                break;
            }
            let mut list = notified.borrow_mut();
            if list.try_reserve(1).is_ok() {
                list.push(target);
            }
        }
        let out = core::mem::take(&mut *notified.borrow_mut());
        match veto {
            Some(st) => Err((st, out)),
            None => Ok(out),
        }
    })
}

/// Synchronously deliver `GUID_TARGET_DEVICE_REMOVE_CANCELLED` in reverse
/// order to registrations previously notified by [`query_remove`].
pub(crate) fn cancel_remove(notified: &[(u64, usize)]) {
    if notified.is_empty() {
        return;
    }
    crate::kcore::irql::expect_passive("pnp::notify::cancel_remove");
    let Ok(block) = pool::PoolBlock::try_alloc_zeroed(
        size_of::<TARGET_DEVICE_REMOVAL_NOTIFICATION>(),
        super::TAG,
    ) else {
        return;
    };
    seh::drop_on_unwind(core::cell::RefCell::new(block), |block| {
        for &target in notified.iter().rev() {
            let ptr = write_target_removal_event(
                target,
                GUID_TARGET_DEVICE_REMOVE_CANCELLED,
                &mut block.borrow_mut(),
            );
            let _ = call(target.0, EVENT_CATEGORY_TARGET_DEVICE_CHANGE, ptr.addr());
        }
    });
}

/// The interface `link` of `class` was enabled or disabled: queue delivery to
/// every registration for the class on the serialized notification queue,
/// preserving FIFO arrival/removal order while avoiding lock inversions.
pub(crate) fn interface_changed(class: &[u8; 16], link: &str, arrived: bool) {
    let ids = REGISTRATIONS
        .lock()
        .matching_interface(EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE, class);
    if ids.is_empty() {
        return;
    }
    enqueue_event(NotifyEvent::Interface {
        ids,
        class: *class,
        link: String::from(link),
        arrived,
    });
}

/// [`IoRegisterPlugPlayNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterplugplaynotification):
/// have `callback` called with `context` for events of `category`. The
/// registration holds a reference to `driver` until it is taken back.
///
/// For interface changes, `data` is the class's GUID, and with
/// `PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES` the
/// callback is called, before this returns, for each interface of the
/// class that is enabled now. Target-device registrations receive custom
/// events (`IoReportTargetDeviceChangeAsynchronous`) and removal
/// notifications (`GUID_TARGET_DEVICE_REMOVE_COMPLETE`); hardware-profile
/// registrations are kept and never called.
///
/// # Safety
/// `driver` is a live driver object; `callback` is a notification
/// callback of that driver; for interface changes `data` points to a
/// GUID; `handle` is writable.
pub(crate) unsafe extern "C" fn IoRegisterPlugPlayNotification(
    category: u32,
    flags: u32,
    data: *const c_void,
    driver: *mut DRIVER_OBJECT,
    callback: usize,
    context: usize,
    handle: *mut *mut c_void,
) -> NTSTATUS {
    crate::kcore::irql::expect_passive("IoRegisterPlugPlayNotification");
    let class = match category {
        EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: per the contract.
            unsafe { data.cast::<[u8; 16]>().read_unaligned() }
        }
        EVENT_CATEGORY_HARDWARE_PROFILE_CHANGE | EVENT_CATEGORY_TARGET_DEVICE_CHANGE => [0; 16],
        _ => return STATUS_INVALID_DEVICE_REQUEST,
    };
    if driver.is_null() || callback == 0 || handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // A device's changes are those of the device the file's stack says
    // it is (`TargetDeviceRelation`), as Windows asks.
    let (target_ref, file) = if category == EVENT_CATEGORY_TARGET_DEVICE_CHANGE {
        // SAFETY: per the contract, `data` is an open file object.
        match unsafe { related_target(data.cast_mut().cast()) } {
            Ok(target) => (Some(target), data as usize),
            Err(status) => return status,
        }
    } else {
        (None, 0)
    };
    // Reference `driver` BEFORE publishing the entry into `REGISTRATIONS`
    // so a concurrent callback/unregistration can never dereference `driver`
    // before the registration's reference is taken.
    // SAFETY: per the contract, `driver` is a live `DRIVER_OBJECT`.
    let driver_ref = unsafe { object::ObRef::<DRIVER_OBJECT>::new_typed(driver) };
    let spec = Spec {
        category,
        class,
        target: target_ref.as_ref().map_or(0, |t| t.as_ptr().addr()),
        file,
        driver: driver_ref.as_ptr().addr(),
        callback,
        context,
    };
    let Some(id) = REGISTRATIONS.lock().register(spec) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let _ = driver_ref.into_typed_raw();
    if let Some(t) = target_ref {
        let _ = t.into_raw();
    }
    // SAFETY: per the contract: caller's place for the opaque handle value.
    unsafe {
        handle
            .cast::<usize>()
            .write_unaligned(crate::rt::usize_from_u64(id));
    }
    if category == EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE
        && flags & PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES != 0
    {
        for link in super::interface::enabled_of(&class) {
            tell(&[id], &class, &link, true);
        }
    }
    STATUS_SUCCESS
}

/// [`IoUnregisterPlugPlayNotificationEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregisterplugplaynotificationex):
/// take a registration back. No callback begins after this is called;
/// one in progress on another thread is waited for via a kernel event.
/// Called from inside the registration's own callback, it does not wait for
/// itself.
///
/// # Safety
/// `handle` came from `IoRegisterPlugPlayNotification` and has not
/// been taken back.
pub(crate) unsafe extern "C" fn IoUnregisterPlugPlayNotificationEx(
    handle: *mut c_void,
) -> NTSTATUS {
    let id = handle.addr() as u64;
    let me = crate::kcore::pcr::current_thread() as usize;
    // Pre-allocate the notification event outside `REGISTRATIONS` (a spinlock
    // at DISPATCH) only when we can wait at `PASSIVE_LEVEL`. Keep `waiter_ev`
    // in an outer binding so it drops strictly after `REGISTRATIONS` unlocks.
    let mut waiter_ev = (crate::kcore::irql::current() == crate::kcore::irql::PASSIVE_LEVEL)
        .then(crate::object::create_notification_event_ref)
        .flatten();
    let mut parked_ev: Option<object::ObRef<KEVENT>> = None;
    let outcome = {
        let mut registrations = REGISTRATIONS.lock();
        registrations.unregister(id, me, || {
            let ev = waiter_ev.take()?;
            parked_ev = Some(ev.clone());
            Some(ev)
        })
    };
    drop(waiter_ev);
    let release = match outcome {
        Unregistered::Invalid => return STATUS_INVALID_PARAMETER,
        Unregistered::WhenItReturns => None,
        Unregistered::Gone(refs) => Some(refs),
        Unregistered::Wait => {
            crate::kcore::irql::expect_passive("IoUnregisterPlugPlayNotificationEx");
            if let Some(ev) = parked_ev {
                crate::object::event::wait_event_ref(&ev);
            }
            None
        }
        Unregistered::WaitFallback => {
            crate::kcore::irql::expect_passive("IoUnregisterPlugPlayNotificationEx");
            loop {
                if let Some(refs) = REGISTRATIONS.lock().try_finalize_fallback(id) {
                    break Some(refs);
                }
                // SAFETY: relative fallback delay if event allocation failed.
                unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
            }
        }
    };
    if let Some(refs) = release {
        // SAFETY: `refs` are the removed registration's own OB references.
        unsafe { release_refs(refs) };
    }
    STATUS_SUCCESS
}

/// A custom event on its way to a worker: the work item, the device,
/// the reporter's callback and its context, then the event's copy.
#[repr(C)]
struct Report {
    item: nk_ntabi::ex::WORK_QUEUE_ITEM,
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    callback: usize,
    context: usize,
}

/// The physical device object a file system's volume answers for, with
/// a reference: the target-device relation of the top of the stack a
/// request on `file` goes to, the file system's volume device on a
/// mounted volume, as Windows' `IoGetRelatedTargetDevice` asks it.
///
/// # Safety
/// `file` is an open file object. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe fn related_target(
    file: *mut nk_ntabi::io::FILE_OBJECT,
) -> Result<super::node::Pdo, NTSTATUS> {
    // SAFETY: `file` is a live open `FILE_OBJECT` whose related device is valid.
    let related_raw = unsafe { crate::io::file::related_device(file) };
    // SAFETY: `related_raw` is a live `DEVICE_OBJECT` returned by `related_device`.
    let related = unsafe { super::node::Pdo::reference(related_raw) };
    let reported =
        super::query::relations(&related, TARGET_DEVICE_RELATION)?.ok_or(STATUS_NOT_SUPPORTED)?;
    let first = reported.into_iter().next().ok_or(STATUS_NOT_SUPPORTED)?;
    // Any extra reported PDOs drop automatically with `reported`.
    Ok(first)
}

/// A report of `notification` for `device`, copied into a block for
/// [`deliver`]; `Err` with Windows' status for an event a driver may not
/// report, a structure too short, or no memory.
///
/// # Safety
/// `device` is a physical device object; `notification` is readable for
/// its `Size`.
unsafe fn report(
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
    callback: usize,
    context: usize,
) -> Result<*mut u8, NTSTATUS> {
    // Read only the fixed header fields (`0..TARGET_DEVICE_CUSTOM_HEADER`, 36 bytes)
    // rather than `size_of::<TARGET_DEVICE_CUSTOM_NOTIFICATION>()` (40 bytes), so
    // valid header-only notifications (`Size == 0x24`) never over-read past the buffer.
    let size_ptr = notification
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            TARGET_DEVICE_CUSTOM_NOTIFICATION,
            Size
        ))
        .cast::<u16>();
    // SAFETY: `notification` is readable for at least its `Version`/`Size` prefix.
    let size = usize::from(unsafe { size_ptr.read_unaligned() });
    if size < TARGET_DEVICE_CUSTOM_HEADER {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    let event_ptr = notification
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            TARGET_DEVICE_CUSTOM_NOTIFICATION,
            Event
        ))
        .cast::<[u8; 16]>();
    // SAFETY: `size >= TARGET_DEVICE_CUSTOM_HEADER`, so `Event` lies within `notification`.
    let event = unsafe { event_ptr.read_unaligned() };
    let name_ptr = notification
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            TARGET_DEVICE_CUSTOM_NOTIFICATION,
            NameBufferOffset
        ))
        .cast::<i32>();
    // SAFETY: `size >= TARGET_DEVICE_CUSTOM_HEADER`, so `NameBufferOffset` lies within `notification`.
    let name = unsafe { name_ptr.read_unaligned() };
    let predefined = [
        GUID_TARGET_DEVICE_QUERY_REMOVE,
        GUID_TARGET_DEVICE_REMOVE_CANCELLED,
        GUID_TARGET_DEVICE_REMOVE_COMPLETE,
    ];
    let data = size.wrapping_sub(TARGET_DEVICE_CUSTOM_HEADER);
    if predefined.contains(&event) || (name != -1 && name as isize > data as isize) {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    let mut block_owner = pool::PoolBlock::try_alloc(size_of::<Report>() + size, super::TAG)?;
    let block = block_owner.as_mut_ptr();
    #[expect(
        clippy::disallowed_methods,
        reason = "embedded WORK_QUEUE_ITEM initialized with WorkerRoutine and Parameter immediately below"
    )]
    // SAFETY: plain C struct initialized immediately below.
    let mut item: nk_ntabi::ex::WORK_QUEUE_ITEM = unsafe { core::mem::zeroed() };
    item.WorkerRoutine = crate::kcore::seh::DriverFn::some(deliver);
    item.Parameter = block.cast();
    // SAFETY: `device` is a live PDO referenced until `ReportGuard::drop`.
    let dev_ptr =
        unsafe { object::ObRef::<nk_ntabi::io::DEVICE_OBJECT>::new_typed(device) }.into_typed_raw();
    let record = block.cast::<Report>();
    // SAFETY: `record` points to the fresh `Report` prefix of `block`.
    unsafe {
        record.write(Report {
            item,
            device: dev_ptr,
            callback,
            context,
        });
    }
    // SAFETY: `notification` is readable for `size` bytes and `block` has `size` trailing bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(
            notification.cast::<u8>(),
            block.wrapping_add(size_of::<Report>()),
            size,
        );
    }
    Ok(block_owner.into_raw())
}

/// [`IoReportTargetDeviceChangeAsynchronous`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechangeasynchronous):
/// tell the registrations for `device`'s changes of the custom event
/// `notification`, from a worker thread, each with its own file object
/// in the structure; then call `callback` with `context`, if given. The
/// event is copied, and `STATUS_PENDING` answered at once. One of the
/// predefined removal events, or a structure too short for its header
/// or its name, is `STATUS_INVALID_DEVICE_REQUEST`, as Windows answers.
///
/// Deliver a custom target-device change notification either synchronously
/// (in the caller's thread at `PASSIVE_LEVEL`) or asynchronously via a delayed
/// work item.
///
/// # Safety
/// `device` is a physical device object; `notification` is readable for its
/// `Size`; `callback` is null (`0`) or a valid caller completion routine.
pub(crate) unsafe fn report_target_change(
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
    synchronous: bool,
    callback: usize,
    context: usize,
) -> NTSTATUS {
    // SAFETY: caller guarantees `device` and `notification` are valid.
    match unsafe { report(device, notification, callback, context) } {
        Ok(block) => {
            if synchronous {
                // SAFETY: the block `report` made; `deliver` frees it.
                unsafe { deliver(block.cast()) };
                STATUS_SUCCESS
            } else {
                let item = block
                    .wrapping_add(core::mem::offset_of!(Report, item))
                    .cast::<nk_ntabi::ex::WORK_QUEUE_ITEM>();
                // SAFETY: `block` holds an initialized `Report` whose work item stays alive until `deliver`.
                unsafe {
                    crate::executive::work::queue_raw(item, nk_ntabi::ex::DELAYED_WORK_QUEUE);
                }
                STATUS_PENDING
            }
        }
        Err(status) => status,
    }
}

/// # Safety
/// `device` is a physical device object; `notification` is readable for
/// its `Size`; `callback` is null or a routine of the caller's.
#[deprecated(note = "NT export shim; interior code must call `pnp::notify::report_target_change`")]
pub(crate) unsafe extern "C" fn IoReportTargetDeviceChangeAsynchronous(
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
    callback: usize,
    context: usize,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { report_target_change(device, notification, false, callback, context) }
}

/// [`IoReportTargetDeviceChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechange):
/// synchronously deliver a custom target-device PnP notification (`fvevol.sys`).
///
/// # Safety
/// Same as [`IoReportTargetDeviceChangeAsynchronous`], called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoReportTargetDeviceChange(
    physical_device_object: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification_structure: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { report_target_change(physical_device_object, notification_structure, true, 0, 0) }
}

/// RAII owner for a `Report` pool block and its referenced PDO across
/// target-device notification delivery and reporter completion callbacks.
struct ReportGuard {
    _device: object::ObRef<nk_ntabi::io::DEVICE_OBJECT>,
    _block: Option<pool::PoolBlock>,
}

/// The worker's part of [`IoReportTargetDeviceChangeAsynchronous`].
///
/// # Safety
/// `parameter` is the report's block.
unsafe extern "C" fn deliver(parameter: *mut c_void) {
    let block = parameter.cast::<u8>();
    // SAFETY: `block` is the uniquely owned `Report` pool allocation from `report`.
    let block_owner = unsafe { pool::PoolBlock::adopt(block) };
    let (device, callback, context) = {
        // SAFETY: `block` starts with an initialized `Report` owned by `deliver`.
        let report = unsafe { &*block.cast::<Report>() };
        (report.device, report.callback, report.context)
    };
    // SAFETY: `report.device` holds the +1 OB reference taken in `report`.
    let device_ref = unsafe { object::ObRef::<nk_ntabi::io::DEVICE_OBJECT>::adopt_typed(device) };
    let copy = block
        .wrapping_add(size_of::<Report>())
        .cast::<TARGET_DEVICE_CUSTOM_NOTIFICATION>();
    let targets = REGISTRATIONS
        .lock()
        .matching_target(EVENT_CATEGORY_TARGET_DEVICE_CHANGE, device.addr());
    let owner = (
        ReportGuard {
            _device: device_ref,
            _block: block_owner,
        },
        targets,
    );
    seh::drop_on_unwind(owner, |(_, targets)| {
        let file_slot = copy
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(
                TARGET_DEVICE_CUSTOM_NOTIFICATION,
                FileObject
            ))
            .cast::<*mut nk_ntabi::io::FILE_OBJECT>();
        for &(id, file) in targets {
            // SAFETY: `file_slot` points into the live `ReportGuard` pool block.
            unsafe { file_slot.write_unaligned(file as *mut _) };
            let _ = call(id, EVENT_CATEGORY_TARGET_DEVICE_CHANGE, copy.addr());
        }
        if callback != 0 {
            // SAFETY: the reporter's routine, called at `PASSIVE_LEVEL` with
            // its context; `ReportGuard` and `targets` are covered by
            // `drop_on_unwind`.
            unsafe { seh::call(callback, [context, 0, 0, 0], &Guard::Nothing) };
        }
    });
}
