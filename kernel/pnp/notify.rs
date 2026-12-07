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

use crate::ke::seh::{self, Guard};
use crate::ke::{Rank, SpinLock};
use crate::mm::pool;
use crate::ob::object;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::io::{DRIVER_OBJECT, UNICODE_STRING};
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;

/// Monotonic identifier for registrations and unregister claims so queued
/// worker deliveries never match a replacement registration that reused an
/// address (ABA).
// ATOMIC(stat): monotonic PnP notification registration ID generator
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// One registration. Its address is the opaque handle handed to the driver;
/// queued notifications match by its monotonic [`id`](Self::id) and category.
struct Registration {
    id: u64,
    category: u32,
    /// For interface changes: the class.
    class: [u8; 16],
    /// For a device's changes: the device (the physical device object
    /// of the file's stack, which the registration holds a reference
    /// to) and the file the driver named.
    target: usize,
    file: usize,
    driver: usize,
    callback: usize,
    context: usize,
    /// Callbacks in progress, and the threads currently executing them.
    calls: u32,
    active_callers: Vec<usize>,
    /// Taken back: no further callback begins.
    gone: bool,
    /// Claim token of the unregister call that owns finalization (0 = active).
    unregistered_by: u64,
    /// Set when the callback itself unregistered this entry, transferring
    /// removal and reference release to [`call`] on callback return.
    self_unregistered: bool,
}

#[expect(
    clippy::vec_box,
    reason = "a registration's address is the handle a driver holds"
)]
static REGISTRATIONS: SpinLock<Vec<alloc::boxed::Box<Registration>>> =
    SpinLock::new(Rank::PnpNotifyRegistrations, Vec::new());

/// Release the object references held by a removed registration, outside
/// `REGISTRATIONS`.
///
/// # Safety
/// `driver` and (when nonzero) `target` are the registration's own references.
unsafe fn release_refs(driver: usize, target: usize) {
    // SAFETY: per the contract.
    unsafe {
        if target != 0 {
            object::dereference(target as *mut u8);
        }
        object::dereference(driver as *mut u8);
    }
}

/// Drop one active callback invocation on `id` by thread `me`, finalizing any
/// deferred self-unregistration outside `REGISTRATIONS`.
fn finish_call(id: u64, me: usize) {
    let finalized = {
        let mut registrations = REGISTRATIONS.lock();
        if let Some(at) = registrations.iter().position(|r| r.id == id) {
            registrations[at].calls -= 1;
            if let Some(pos) = registrations[at]
                .active_callers
                .iter()
                .position(|&t| t == me)
            {
                registrations[at].active_callers.swap_remove(pos);
                registrations[at].active_callers.shrink_to_fit();
            }
            // Only remove here when the callback itself unregistered this
            // entry; an external unregister waits for `calls == 0` and owns
            // removal and reference release.
            (registrations[at].self_unregistered && registrations[at].calls == 0).then(|| {
                let removed = registrations.swap_remove(at);
                registrations.shrink_to_fit();
                (removed.driver, removed.target)
            })
        } else {
            None
        }
    };
    if let Some((driver, target)) = finalized {
        // SAFETY: the registration's references, released outside the lock.
        unsafe { release_refs(driver, target) };
    }
}

/// SEH unwind cleanup for [`call`] when a driver callback raises an exception.
///
/// # Safety
/// `context` points to a `(u64, usize)` (`(id, thread_addr)`) on the frame of
/// [`call`] that is currently unwinding.
unsafe fn undo_call(context: *mut c_void) {
    // SAFETY: per the contract.
    let (id, me) = unsafe { *context.cast::<(u64, usize)>() };
    finish_call(id, me);
}

/// Call `callback(structure, context)` for the registration `id` of `category`,
/// if it is still registered.
fn call(id: u64, category: u32, structure: *mut c_void) {
    let me = crate::ke::pcr::current_thread() as usize;
    let target = {
        let mut registrations = REGISTRATIONS.lock();
        registrations
            .iter_mut()
            .find(|r| r.id == id && r.category == category && !r.gone)
            .and_then(|r| {
                if r.active_callers.try_reserve_exact(1).is_err() {
                    return None;
                }
                r.calls += 1;
                r.active_callers.push(me);
                Some((r.callback, r.context))
            })
    };
    let Some((callback, context)) = target else {
        return;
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
    unsafe { seh::call(callback, [structure.addr(), context, 0, 0], &guard) };
    finish_call(id, me);
}

/// Tell `ids` that the interface `link` of `class` arrived or went.
fn tell(ids: &[u64], class: &[u8; 16], link: &str, arrived: bool) {
    if ids.is_empty() {
        return;
    }
    crate::ke::irql::expect_passive("a Plug and Play notification");
    // The structure and the name are the callbacks' to read during the
    // call: in the pool, reached by pointer only.
    let mut name: Vec<u16> = link.encode_utf16().chain([0]).collect();
    let bytes = size_of::<DEVICE_INTERFACE_CHANGE_NOTIFICATION>() + size_of::<UNICODE_STRING>();
    let block = pool::alloc_zeroed(bytes, super::TAG);
    if block.is_null() {
        return;
    }
    let structure = block.cast::<DEVICE_INTERFACE_CHANGE_NOTIFICATION>();
    // SAFETY: a fresh zeroed block with room for the structure and the
    // counted string behind it; `name` outlives the calls.
    unsafe {
        let string = structure.add(1).cast::<UNICODE_STRING>();
        string.write(UNICODE_STRING {
            Length: ((name.len() - 1) * 2) as u16,
            MaximumLength: (name.len() * 2) as u16,
            Buffer: name.as_mut_ptr(),
        });
        structure.write(DEVICE_INTERFACE_CHANGE_NOTIFICATION {
            Version: 1,
            Size: size_of::<DEVICE_INTERFACE_CHANGE_NOTIFICATION>() as u16,
            Event: if arrived {
                GUID_DEVICE_INTERFACE_ARRIVAL
            } else {
                GUID_DEVICE_INTERFACE_REMOVAL
            },
            InterfaceClassGuid: *class,
            SymbolicLinkName: string,
        });
    }
    for &id in ids {
        call(id, EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE, structure.cast());
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(block) }.ok();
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
                crate::ob::event::signal_event_ref(&ev);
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
                let block =
                    pool::alloc_zeroed(size_of::<TARGET_DEVICE_REMOVAL_NOTIFICATION>(), super::TAG);
                if !block.is_null() {
                    let notif = block.cast::<TARGET_DEVICE_REMOVAL_NOTIFICATION>();
                    for &(id, file) in &targets {
                        // SAFETY: freshly allocated notification block.
                        unsafe {
                            notif.write(TARGET_DEVICE_REMOVAL_NOTIFICATION {
                                Version: 1,
                                Size: size_of::<TARGET_DEVICE_REMOVAL_NOTIFICATION>() as u16,
                                Event: GUID_TARGET_DEVICE_REMOVE_COMPLETE,
                                FileObject: file as *mut _,
                            });
                        }
                        call(id, EVENT_CATEGORY_TARGET_DEVICE_CHANGE, notif.cast());
                    }
                    // SAFETY: pool block is uniquely owned and no longer referenced.
                    unsafe { pool::free(block) }.ok();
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
        let item = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(unsafe {
            core::mem::zeroed::<nk_ntabi::ex::WORK_QUEUE_ITEM>()
        }));
        // SAFETY: `item` stays allocated until `drain_queue` frees it.
        unsafe {
            (*item).WorkerRoutine = crate::ke::seh::DriverFn::some(drain_queue);
            (*item).Parameter = item.cast();
            crate::ex::work::ExQueueWorkItem(item, nk_ntabi::ex::DELAYED_WORK_QUEUE);
        }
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
        let Some(ev) = crate::ob::create_notification_event_ref() else {
            // SAFETY: relative fallback delay if event allocation fails.
            unsafe { crate::ke::wait::wait(None, Some(-10_000)) };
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
        crate::ob::event::wait_event_ref(&ev);
    }
}

/// Notify every `EVENT_CATEGORY_TARGET_DEVICE_CHANGE` registration targeting
/// `pdo` that the device has been removed (`GUID_TARGET_DEVICE_REMOVE_COMPLETE`).
/// Delivered on the serialized notification queue so callers holding the PnP
/// engine mutex do not deadlock with callbacks that unregister or close handles.
pub(crate) fn device_removed(pdo: usize) {
    let targets: Vec<(u64, usize)> = REGISTRATIONS
        .lock()
        .iter()
        .filter(|r| r.category == EVENT_CATEGORY_TARGET_DEVICE_CHANGE && r.target == pdo && !r.gone)
        .map(|r| (r.id, r.file))
        .collect();
    if targets.is_empty() {
        return;
    }
    enqueue_event(NotifyEvent::TargetRemoval { targets });
}

/// The interface `link` of `class` was enabled or disabled: queue delivery to
/// every registration for the class on the serialized notification queue,
/// preserving FIFO arrival/removal order while avoiding lock inversions.
pub(crate) fn interface_changed(class: &[u8; 16], link: &str, arrived: bool) {
    let ids: Vec<u64> = REGISTRATIONS
        .lock()
        .iter()
        .filter(|r| {
            r.category == EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE && r.class == *class && !r.gone
        })
        .map(|r| r.id)
        .collect();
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
    crate::ke::irql::expect_passive("IoRegisterPlugPlayNotification");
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
    let (target, file) = if category == EVENT_CATEGORY_TARGET_DEVICE_CHANGE {
        // SAFETY: per the contract, `data` is an open file object.
        match unsafe { related_target(data.cast_mut().cast()) } {
            Ok(target) => (target, data as usize),
            Err(status) => return status,
        }
    } else {
        (0, 0)
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let registration = alloc::boxed::Box::new(Registration {
        id,
        category,
        class,
        target,
        file,
        driver: driver as usize,
        callback,
        context,
        calls: 0,
        active_callers: Vec::new(),
        gone: false,
        unregistered_by: 0,
        self_unregistered: false,
    });
    let own = core::ptr::from_ref::<Registration>(&registration) as usize;
    // Reference `driver` BEFORE publishing `registration` into `REGISTRATIONS`
    // so a concurrent callback/unregistration can never dereference `driver`
    // before the registration's reference is taken.
    // SAFETY: per the contract, `driver` is a live `DRIVER_OBJECT`.
    unsafe { object::reference(driver.cast()) };
    {
        let mut registrations = REGISTRATIONS.lock();
        if registrations.try_reserve_exact(1).is_err() {
            drop(registrations);
            // SAFETY: release reference taken above on allocation failure.
            unsafe { object::dereference(driver.cast()) };
            if target != 0 {
                // SAFETY: `related_target` returned a referenced PDO.
                unsafe { object::dereference(target as *mut u8) };
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        registrations.push(registration);
    }
    // SAFETY: per the contract: caller's place for the handle.
    unsafe {
        handle.write_unaligned(own as *mut c_void);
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
/// one in progress on another thread is waited for. Called from inside
/// the registration's own callback, it does not wait for itself.
///
/// # Safety
/// `handle` came from `IoRegisterPlugPlayNotification` and has not
/// been taken back.
pub(crate) unsafe extern "C" fn IoUnregisterPlugPlayNotificationEx(
    handle: *mut c_void,
) -> NTSTATUS {
    let own = handle as usize;
    let me = crate::ke::pcr::current_thread() as usize;
    let claim = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let refs = loop {
        {
            let mut registrations = REGISTRATIONS.lock();
            let Some(at) = registrations
                .iter()
                .position(|r| core::ptr::from_ref::<Registration>(r) as usize == own)
            else {
                return STATUS_INVALID_PARAMETER;
            };
            let found = &mut registrations[at];
            if found.unregistered_by == 0 {
                found.gone = true;
                found.unregistered_by = claim;
            } else if found.unregistered_by != claim {
                // Another unregister call (or self-unregister) already claimed this handle.
                return STATUS_INVALID_PARAMETER;
            }
            if found.calls == 0 {
                let removed = registrations.swap_remove(at);
                registrations.shrink_to_fit();
                break Some((removed.driver, removed.target));
            }
            if found.active_callers.contains(&me) {
                // Self-unregister from inside the callback: defer removal and
                // reference release to `call` when the last active callback
                // returns so the driver and target objects stay pinned while
                // callbacks run.
                found.self_unregistered = true;
                break None;
            }
        }
        // A callback is running on another thread: sleep briefly rather than
        // spinning on yield_now so a higher-priority unregisterer cannot
        // starve a lower-priority callback thread on a single-CPU system.
        crate::ke::irql::expect_passive("IoUnregisterPlugPlayNotificationEx");
        // SAFETY: relative delay wait at PASSIVE_LEVEL with no object.
        unsafe { crate::ke::wait::wait(None, Some(-10_000)) };
    };
    if let Some((driver, target)) = refs {
        // SAFETY: the registration's references, released outside the lock.
        unsafe { release_refs(driver, target) };
    }
    STATUS_SUCCESS
}

/// [`IoUnregisterPlugPlayNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregisterplugplaynotification):
/// as `IoUnregisterPlugPlayNotificationEx`.
///
/// # Safety
/// As `IoUnregisterPlugPlayNotificationEx`.
pub(crate) unsafe extern "C" fn IoUnregisterPlugPlayNotification(handle: *mut c_void) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { IoUnregisterPlugPlayNotificationEx(handle) }
}

/// A custom event on its way to a worker: the work item, the device,
/// the reporter's callback and its context, then the event's copy.
#[repr(C)]
struct Report {
    item: nk_ntabi::ex::WORK_QUEUE_ITEM,
    device: usize,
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
) -> Result<usize, NTSTATUS> {
    // SAFETY: per the contract, `file` is an open file object whose related device is live.
    let related = unsafe { super::node::Pdo::reference(crate::io::file::related_device(file)) };
    let reported =
        super::query::relations(&related, TARGET_DEVICE_RELATION)?.ok_or(STATUS_NOT_SUPPORTED)?;
    let first = reported.into_iter().next().ok_or(STATUS_NOT_SUPPORTED)?;
    // Any extra reported PDOs drop automatically with `reported`.
    Ok(first.into_raw() as usize)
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
    // SAFETY: per the contract; the header is read field by field.
    let (event, size, name) = unsafe {
        (
            (&raw const (*notification).Event).read_unaligned(),
            usize::from((&raw const (*notification).Size).read_unaligned()),
            (&raw const (*notification).NameBufferOffset).read_unaligned(),
        )
    };
    let predefined = [
        GUID_TARGET_DEVICE_QUERY_REMOVE,
        GUID_TARGET_DEVICE_REMOVE_CANCELLED,
        GUID_TARGET_DEVICE_REMOVE_COMPLETE,
    ];
    let data = size.wrapping_sub(TARGET_DEVICE_CUSTOM_HEADER);
    if predefined.contains(&event)
        || size < TARGET_DEVICE_CUSTOM_HEADER
        || (name != -1 && name as isize > data as isize)
    {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    let block = pool::alloc(size_of::<Report>() + size, super::TAG);
    if block.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    // SAFETY: a fresh block with room for the report and the copy; the
    // device is referenced until the report is delivered.
    unsafe {
        object::reference(device.cast());
        let record = block.cast::<Report>();
        #[expect(
            clippy::disallowed_methods,
            reason = "embedded WORK_QUEUE_ITEM initialized with WorkerRoutine and Parameter below"
        )]
        record.write(Report {
            item: core::mem::zeroed(),
            device: device as usize,
            callback,
            context,
        });
        core::ptr::copy_nonoverlapping(
            notification.cast::<u8>(),
            block.add(size_of::<Report>()),
            size,
        );
        (*record).item.WorkerRoutine = crate::ke::seh::DriverFn::some(deliver);
        (*record).item.Parameter = block.cast();
    }
    Ok(block)
}

/// [`IoReportTargetDeviceChangeAsynchronous`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechangeasynchronous):
/// tell the registrations for `device`'s changes of the custom event
/// `notification`, from a worker thread, each with its own file object
/// in the structure; then call `callback` with `context`, if given. The
/// event is copied, and `STATUS_PENDING` answered at once. One of the
/// predefined removal events, or a structure too short for its header
/// or its name, is `STATUS_INVALID_DEVICE_REQUEST`, as Windows answers.
///
/// # Safety
/// `device` is a physical device object; `notification` is readable for
/// its `Size`; `callback` is null or a routine of the caller's.
pub(crate) unsafe extern "C" fn IoReportTargetDeviceChangeAsynchronous(
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
    callback: usize,
    context: usize,
) -> NTSTATUS {
    // SAFETY: per the contract.
    match unsafe { report(device, notification, callback, context) } {
        Ok(block) => {
            // SAFETY: the block `report` made, its work item set up.
            unsafe {
                let record = block.cast::<Report>();
                crate::ex::work::ExQueueWorkItem(
                    &raw mut (*record).item,
                    nk_ntabi::ex::DELAYED_WORK_QUEUE,
                );
            }
            STATUS_PENDING
        }
        Err(status) => status,
    }
}

/// What Windows' `IoReportTargetDeviceChange` does for a custom event:
/// tell the registrations for `device` before returning, in the
/// caller's thread.
///
/// # Safety
/// As [`IoReportTargetDeviceChangeAsynchronous`], at `PASSIVE_LEVEL`.
pub(crate) unsafe fn report_target_change(
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
) -> NTSTATUS {
    // SAFETY: per the contract.
    match unsafe { report(device, notification, 0, 0) } {
        Ok(block) => {
            // SAFETY: the block `report` made; `deliver` frees it.
            unsafe { deliver(block.cast()) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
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
    unsafe { report_target_change(physical_device_object, notification_structure) }
}

/// RAII owner for a `Report` pool block and its referenced PDO across
/// target-device notification delivery and reporter completion callbacks.
struct ReportGuard {
    block: *mut u8,
    device: usize,
}

impl Drop for ReportGuard {
    fn drop(&mut self) {
        // SAFETY: `self.device` holds the +1 OB reference taken in `report`
        // and `self.block` is the uniquely owned pool allocation.
        unsafe {
            object::dereference(self.device as *mut u8);
            pool::free(self.block).ok();
        }
    }
}

/// The worker's part of [`IoReportTargetDeviceChangeAsynchronous`].
///
/// # Safety
/// `parameter` is the report's block.
unsafe extern "C" fn deliver(parameter: *mut c_void) {
    let block = parameter.cast::<u8>();
    // SAFETY: per the contract; `block` starts with a `Report` followed by the
    // copied notification payload.
    let (device, callback, context, copy) = unsafe {
        let report = block.cast::<Report>();
        (
            (*report).device,
            (*report).callback,
            (*report).context,
            block
                .add(size_of::<Report>())
                .cast::<TARGET_DEVICE_CUSTOM_NOTIFICATION>(),
        )
    };
    let targets: Vec<(u64, usize)> = REGISTRATIONS
        .lock()
        .iter()
        .filter(|r| {
            r.category == EVENT_CATEGORY_TARGET_DEVICE_CHANGE && r.target == device && !r.gone
        })
        .map(|r| (r.id, r.file))
        .collect();
    let owner = (ReportGuard { block, device }, targets);
    seh::drop_on_unwind(owner, |(_, targets)| {
        for &(id, file) in targets {
            // SAFETY: `copy` points into the live `ReportGuard` pool block.
            unsafe { (&raw mut (*copy).FileObject).write_unaligned(file as *mut _) };
            call(id, EVENT_CATEGORY_TARGET_DEVICE_CHANGE, copy.cast());
        }
        if callback != 0 {
            // SAFETY: the reporter's routine, called at `PASSIVE_LEVEL` with
            // its context; `ReportGuard` and `targets` are covered by
            // `drop_on_unwind`.
            unsafe { seh::call(callback, [context, 0, 0, 0], &Guard::Nothing) };
        }
    });
}
