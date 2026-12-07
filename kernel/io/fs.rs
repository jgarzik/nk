//! File systems: their registration, the mount request, and the small
//! routines file systems call on the I/O manager.
//!
//! A file system registers its control devices (`IoRegisterFileSystem`)
//! on one of four queues by device type: disk, CD-ROM, tape, network.
//! A new one goes at the head, a low-priority one just ahead of the
//! last, which on the disk, CD-ROM and tape queues is RAW (`io::raw`,
//! registered at boot). Opening a device with a volume parameter block
//! that nothing is mounted on (`io::mount`) walks the queue for the
//! device's type with `IRP_MN_MOUNT_VOLUME` until one file system takes
//! the volume, as Windows' `IopMountVolume` does: the rules of the walk
//! are `nk_io::mount`, read in the pinned kernel, the mounts of one
//! device are serialised by its `DeviceLock`, and the queue is not held
//! while a file system is asked: one that registers or goes meanwhile
//! sends the walk back to the head.

#![allow(non_snake_case)]

use super::{device, irp};
use crate::ke::{self, Rank, SpinLock};
use crate::mm::pool::PoolArc;
use crate::ob::object::{self, ObRef};
use alloc::vec::Vec;
use nk_io::mount::{self as rules, Next, Offer, Queue};
use nk_ntabi::io::*;
use nk_ntabi::status::*;
use nk_ntabi::thread::{DEVICE_TO_VERIFY, MISC_FLAG_SYSTEM_THREAD, MISC_FLAGS, TOP_LEVEL_IRP};

const TAG_FS_NOTIFY: u32 = u32::from_le_bytes(*b"IoFn");

/// Registered file-system registration-change callback entry with
/// `ex::rundown::Rundown` protection so `IoUnregisterFsRegistrationChange`
/// waits on an event for in-flight `notify_fs_change` invocations before
/// dropping the driver reference.
struct FsNotification {
    driver: usize,
    callback: usize,
    rundown: crate::ex::rundown::Rundown,
}

/// The registered file systems' control devices, each queue in the
/// order its file systems are asked; how many registrations there have
/// been, which tells a mount walk the queues changed under it; and
/// whether the system has shut its file systems down.
struct Database {
    queues: [Vec<usize>; 4],
    changes: u32,
    shut_down: bool,
    /// Entries registered via `IoRegisterFsRegistrationChangeMountAware`.
    notifications: Vec<PoolArc<FsNotification>>,
}

/// Windows keeps this under `IopDatabaseResource`. NK holds its lock
/// only to look at or change the queues, never across a request.
static DATABASE: SpinLock<Database> = SpinLock::new(
    Rank::TableLeaf,
    Database {
        queues: [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
        changes: 0,
        shut_down: false,
        notifications: Vec::new(),
    },
);

fn index(queue: Queue) -> usize {
    match queue {
        Queue::Disk => 0,
        Queue::CdRom => 1,
        Queue::Tape => 2,
        Queue::Network => 3,
    }
}

/// [`IoRegisterFileSystem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfilesystem):
/// put a file system's control device on the queue for its type. The
/// device is counted while it is registered, and stops initialising.
///
/// # Safety
/// `device` is a live control device of a file system driver.
pub unsafe extern "C" fn IoRegisterFileSystem(device: *mut DEVICE_OBJECT) {
    ke::irql::expect_passive("IoRegisterFileSystem");
    // SAFETY: per the contract.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    let queue = rules::registration_queue(dev.device_type());
    if matches!(queue, Some(Queue::Disk | Queue::CdRom | Queue::Tape)) {
        // SAFETY: per the contract; `dev.driver_object()` is live.
        unsafe {
            super::driver::set_driver_flags(dev.driver_object(), DRVO_BASE_FILESYSTEM_DRIVER)
        };
    }
    let low = dev.flags() & DO_LOW_PRIORITY_FILESYSTEM != 0;
    dev.clear_flags(DO_DEVICE_INITIALIZING);
    {
        let mut database = DATABASE.lock();
        if let Some(queue) = queue {
            let list = &mut database.queues[index(queue)];
            let at = if low { list.len().saturating_sub(1) } else { 0 };
            // Count the control device before publishing it on the
            // queue so concurrent mount walks or unregistrations
            // always see a referenced device (`IoDatabase` -> `ObjectHeader`).
            // SAFETY: per the contract.
            unsafe { device::reference(device) };
            list.insert(at, device.addr());
        }
        database.changes = database.changes.wrapping_add(1);
    }
    // SAFETY: per the contract.
    unsafe { notify_fs_change(device, 1) };
    trace(format_args!("registered {device:p}"));
}

/// RAII holder for snapshotted FS-change notification entries so every
/// `RundownGuard` (dropped before its `Arc<FsNotification>`) and the snapshot
/// `Vec` are released on both normal return and SEH unwind.
struct ActiveFsNotifies(Vec<Option<crate::ex::rundown::ArcRundownGuard<FsNotification>>>);

impl Drop for ActiveFsNotifies {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// Notify all registered FS-change callbacks outside [`DATABASE`], pinning
/// each entry's rundown protection under [`DATABASE`] so concurrent
/// unregistration waits until every in-flight callback returns.
///
/// # Safety
/// `device` is a live control device object.
unsafe fn notify_fs_change(device: *mut DEVICE_OBJECT, active: u8) {
    let entries: Vec<Option<crate::ex::rundown::ArcRundownGuard<FsNotification>>> = {
        let database = DATABASE.lock();
        let mut out = Vec::new();
        if out.try_reserve_exact(database.notifications.len()).is_err() {
            return;
        }
        for entry in &database.notifications {
            if let Some(guard) =
                crate::ex::rundown::ArcRundownGuard::try_acquire(entry.clone(), |e| &e.rundown)
            {
                out.push(Some(guard));
            }
        }
        out
    };
    if entries.is_empty() {
        return;
    }
    crate::ke::seh::drop_on_unwind(ActiveFsNotifies(entries), |active_entries| {
        for entry_opt in &mut active_entries.0 {
            let Some(cb) = entry_opt.as_ref().map(|g| g.callback) else {
                continue;
            };
            // SAFETY: registered `PDRIVER_FS_NOTIFICATION` callback kept alive
            // by the entry's `ArcRundownGuard`; `ActiveFsNotifies` drops remaining
            // guards and frees the snapshot `Vec` on normal return or SEH unwind.
            unsafe {
                crate::ke::seh::call(
                    cb,
                    [device.addr(), usize::from(active), 0, 0],
                    &crate::ke::seh::Guard::Nothing,
                );
            }
            drop(entry_opt.take());
        }
    });
}

/// [`IoRegisterFsRegistrationChangeMountAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchangemountaware):
/// register a file-system registration-change callback and invoke it for every
/// currently registered file system control device.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`; `routine` is a valid
/// `PDRIVER_FS_NOTIFICATION`.
pub unsafe extern "C" fn IoRegisterFsRegistrationChangeMountAware(
    driver: *mut DRIVER_OBJECT,
    routine: Option<unsafe extern "C" fn(*mut DEVICE_OBJECT, u8)>,
    _synchronize_with_mounts: u8,
) -> NTSTATUS {
    let Some(routine) = routine else {
        return STATUS_INVALID_PARAMETER;
    };
    if driver.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(entry) = PoolArc::try_new(
        TAG_FS_NOTIFY,
        FsNotification {
            driver: driver.addr(),
            callback: routine as *const () as usize,
            rundown: crate::ex::rundown::Rundown::new(),
        },
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let mut existing: Vec<*mut DEVICE_OBJECT> = {
        let mut database = DATABASE.lock();
        let total_devs: usize = database.queues.iter().map(Vec::len).sum();
        let mut devs = Vec::new();
        if database.notifications.try_reserve(1).is_err()
            || devs.try_reserve_exact(total_devs).is_err()
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        // Hold a reference on `driver` while the registration is active so
        // concurrent `IoEnumerateRegisteredFiltersList` and `notify_fs_change`
        // always observe a live `DRIVER_OBJECT` under `DATABASE`.
        // SAFETY: `driver` is a live `DRIVER_OBJECT` per caller contract.
        unsafe { object::reference(driver.cast()) };
        database.notifications.push(entry);
        for q in &database.queues {
            for &addr in q {
                let dev = core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(addr);
                // SAFETY: registered control device is alive under `DATABASE`.
                unsafe { device::reference(dev) };
                devs.push(dev);
            }
        }
        devs.reverse();
        devs
    };
    struct DevRefs(Vec<*mut DEVICE_OBJECT>);
    impl Drop for DevRefs {
        fn drop(&mut self) {
            for dev in self.0.drain(..) {
                // SAFETY: each remaining pointer holds a device reference from above.
                unsafe { device::dereference(dev) };
            }
        }
    }
    let routine = crate::ke::seh::DriverFn::some(routine);
    crate::ke::seh::drop_on_unwind(DevRefs(core::mem::take(&mut existing)), |refs| {
        use crate::ke::seh::{DriverCall, Guard};
        while let Some(&dev) = refs.0.last() {
            // SAFETY: per caller contract; `dev` remains in `refs.0` across
            // `routine.call` so `DevRefs::drop` releases it if `routine` unwinds.
            unsafe {
                let _ = routine.call((dev, 1), &Guard::Nothing);
                refs.0.pop();
                device::dereference(dev);
            }
        }
    });
    STATUS_SUCCESS
}

/// [`IoUnregisterFsRegistrationChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iounregisterfsregistrationchange):
/// remove a previously registered file-system registration-change callback,
/// waiting for any in-flight `notify_fs_change` callback to finish before
/// releasing the registration's driver reference.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`; `routine` was passed to
/// `IoRegisterFsRegistrationChange*`.
pub unsafe extern "C" fn IoUnregisterFsRegistrationChange(
    driver: *mut DRIVER_OBJECT,
    routine: Option<unsafe extern "C" fn(*mut DEVICE_OBJECT, u8)>,
) {
    let Some(routine) = routine else {
        return;
    };
    if driver.is_null() {
        return;
    }
    let removed =
        {
            let mut database = DATABASE.lock();
            if let Some(pos) = database.notifications.iter().position(|e| {
                e.driver == driver.addr() && e.callback == routine as *const () as usize
            }) {
                let entry = database.notifications.remove(pos);
                if database.notifications.is_empty() {
                    database.notifications.shrink_to_fit();
                }
                Some(entry)
            } else {
                None
            }
        };
    if let Some(entry) = removed {
        let _ = entry.rundown.wait_for_release();
        // SAFETY: matches `object::reference` taken in `IoRegisterFsRegistrationChangeMountAware`.
        unsafe { object::dereference(driver.cast()) };
    }
}

/// [`IoEnumerateRegisteredFiltersList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioenumerateregisteredfilterslist):
/// enumerate drivers that registered for FS registration notifications.
///
/// # Safety
/// `driver_list` is null or writable for `list_size` bytes; `actual_count`
/// is writable.
pub unsafe extern "C" fn IoEnumerateRegisteredFiltersList(
    driver_list: *mut *mut DRIVER_OBJECT,
    list_size: u32,
    actual_count: *mut u32,
) -> NTSTATUS {
    if actual_count.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Acquire OB references while `DATABASE` is held so concurrent
    // unregistration cannot drop a driver between snapshot and reference.
    let drivers: Vec<ObRef> = {
        let database = DATABASE.lock();
        let mut out = Vec::new();
        if out.try_reserve_exact(database.notifications.len()).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        for entry in &database.notifications {
            let drv = core::ptr::with_exposed_provenance_mut::<u8>(entry.driver);
            // SAFETY: registration holds an OB reference on `drv` under `DATABASE`.
            out.push(unsafe { ObRef::new(drv) });
        }
        out
    };
    // SAFETY: per the contract.
    unsafe { actual_count.write_unaligned(drivers.len() as u32) };
    let capacity = (list_size as usize) / size_of::<*mut DRIVER_OBJECT>();
    if driver_list.is_null() || capacity < drivers.len() {
        return if drivers.is_empty() {
            STATUS_SUCCESS
        } else {
            STATUS_BUFFER_TOO_SMALL
        };
    }
    for (i, drv) in drivers.into_iter().enumerate() {
        // SAFETY: per the contract; transfer the caller reference acquired under `DATABASE`.
        unsafe {
            driver_list
                .add(i)
                .write_unaligned(drv.into_raw().cast::<DRIVER_OBJECT>());
        }
    }
    STATUS_SUCCESS
}

/// [`IoUnregisterFileSystem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iounregisterfilesystem):
/// take a control device off its queue, notify registered filter callbacks
/// with `FsActive == 0`, and give up its count.
///
/// # Safety
/// `device` was registered with `IoRegisterFileSystem`.
pub unsafe extern "C" fn IoUnregisterFileSystem(device: *mut DEVICE_OBJECT) {
    ke::irql::expect_passive("IoUnregisterFileSystem");
    let removed = {
        let mut database = DATABASE.lock();
        let mut removed = false;
        for list in &mut database.queues {
            if let Some(at) = list.iter().position(|&d| d == device.addr()) {
                list.remove(at);
                removed = true;
            }
        }
        database.changes = database.changes.wrapping_add(1);
        removed
    };
    if removed {
        // SAFETY: `device` is still alive until our `IoRegisterFileSystem`
        // reference is released below.
        unsafe {
            notify_fs_change(device, 0);
            device::dereference(device);
        }
    }
    trace(format_args!("unregistered {device:p}"));
}

/// Report a step of the mount path under `trace=mount`.
pub fn trace(what: core::fmt::Arguments<'_>) {
    if crate::kd::trace_mount() {
        kprintln!("mount: {what}");
    }
}

/// From now on no volume mounts (`STATUS_TOO_LATE`): the file systems
/// are being shut down.
pub fn stop_mounting() {
    DATABASE.lock().shut_down = true;
}

/// The first control device on the disk, CD-ROM and tape queues that is
/// not in `sent`, counted: the next base file system to send its
/// shutdown request. The queues are looked at afresh each time, as
/// Windows walks them, since a file system unregisters as it shuts down.
pub fn next_base(sent: &[*mut DEVICE_OBJECT]) -> Option<*mut DEVICE_OBJECT> {
    let database = DATABASE.lock();
    let device = database.queues[..3]
        .iter()
        .flatten()
        .map(|&d| core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(d))
        .find(|d| !sent.contains(d))?;
    // SAFETY: a registered device is counted, so live; the lock keeps it
    // registered while it is counted again.
    unsafe { device::reference(device) };
    Some(device)
}

/// Mount a volume on `real`, a device with a volume parameter block,
/// as Windows' `IopMountVolume` does. `allow_raw`: the open names the
/// device itself. `STATUS_SUCCESS` also when another mount got there
/// first.
///
/// # Safety
/// `real` is a live device with a volume parameter block, counted by
/// the caller. At `PASSIVE_LEVEL`.
pub unsafe fn mount_volume(real: *mut DEVICE_OBJECT, allow_raw: bool) -> NTSTATUS {
    /// RAII guard for a storage device's `DeviceLock` synchronization event, paired
    /// with `ke::seh::drop_on_unwind` so a raising filesystem releases the lock
    /// before leaving the critical region.
    ///
    /// # Invariants
    /// `device` is a live `DEVICE_OBJECT` whose `DeviceLock` is currently held
    /// by this thread inside a critical region.
    struct DeviceLockGuard {
        device: *mut DEVICE_OBJECT,
    }
    impl Drop for DeviceLockGuard {
        fn drop(&mut self) {
            // SAFETY: `self.device` is live and `DeviceLock` was acquired before constructing `Self`.
            unsafe {
                let lock = device::DevPtr::from_raw(self.device).device_lock_ptr();
                ke::wait::set_event_raw(lock, 0);
            }
        }
    }
    if DATABASE.lock().shut_down {
        return STATUS_TOO_LATE;
    }
    let crit = ke::mutex::CriticalRegionGuard::enter();
    // SAFETY: per the contract; the device lock is a synchronization
    // event in the device, which outlives the wait.
    unsafe {
        let lock = device::DevPtr::from_raw(real).device_lock_ptr();
        ke::wait::wait(Some(lock.cast()), None);
    }
    // Tuple elements drop left-to-right: release `DeviceLock` before leaving
    // the critical region on both normal return and SEH unwind.
    ke::seh::drop_on_unwind((DeviceLockGuard { device: real }, crit), |_| {
        // SAFETY: `real` is live and its `DeviceLock` is held.
        unsafe { mount_locked(real, allow_raw) }
    })
}

/// `IopMountVolume` with the device's lock held.
///
/// # Safety
/// As [`mount_volume`].
unsafe fn mount_locked(real: *mut DEVICE_OBJECT, allow_raw: bool) -> NTSTATUS {
    /// RAII guard for a device `ReferenceCount` pin (from
    /// `device::reference_unless_deleted`), paired with `ke::seh::drop_on_unwind`
    /// so a raising filesystem never leaks `cdo`.
    ///
    /// # Invariants
    /// `0` is a live `DEVICE_OBJECT` with one `device::reference*` count owned by `Self`.
    struct DeviceRefGuard(*mut DEVICE_OBJECT);
    impl Drop for DeviceRefGuard {
        fn drop(&mut self) {
            // SAFETY: caller transferred ownership of one `device::reference*` pin to `self.0`.
            unsafe { device::dereference(self.0) };
        }
    }
    // SAFETY: per the contract.
    unsafe {
        let real_dev = device::DevPtr::from_raw(real);
        let vpb = real_dev.vpb();
        let flags = super::mount::flags(vpb);
        if flags & VPB_MOUNTED != 0 {
            return STATUS_SUCCESS;
        }
        if flags & VPB_REMOVE_PENDING != 0 {
            return STATUS_NO_SUCH_DEVICE;
        }
        real_dev.clear_flags(DO_VERIFY_VOLUME);
        let target = device::IoGetAttachedDeviceReference(real);
        if target.is_null() {
            return STATUS_NO_SUCH_DEVICE;
        }
        ke::seh::drop_on_unwind(
            ObRef::<DEVICE_OBJECT>::adopt_typed(target),
            |target_guard| {
                let target = target_guard.as_ptr();
                let queue = index(rules::mount_queue(real_dev.device_type()));
                let raw_block = flags & VPB_RAW_MOUNT != 0;
                let mut status = STATUS_UNSUCCESSFUL;
                let mut at = 0;
                enum Pick {
                    Stop,
                    Skip,
                    Ask(*mut DEVICE_OBJECT, usize, u32),
                }
                enum Step {
                    Mounted,
                    Continue(usize),
                    Break,
                }
                loop {
                    let pick = {
                        let database = DATABASE.lock();
                        let list = &database.queues[queue];
                        match list.get(at) {
                            None => Pick::Stop,
                            Some(&addr) => {
                                let len = list.len();
                                match rules::offer(at, len, allow_raw, raw_block) {
                                    Offer::Stop => Pick::Stop,
                                    Offer::Skip => Pick::Skip,
                                    Offer::Ask => {
                                        let cdo = core::ptr::with_exposed_provenance_mut::<
                                            DEVICE_OBJECT,
                                        >(addr);
                                        // Take the device reference while `DATABASE`
                                        // still holds the registration entry, so an
                                        // unregister + delete on another CPU cannot
                                        // free `cdo` before we count it (rank 12 -> 25).
                                        if device::reference_unless_deleted(cdo) {
                                            Pick::Ask(cdo, len, database.changes)
                                        } else {
                                            Pick::Skip
                                        }
                                    }
                                }
                            }
                        }
                    };
                    let (cdo, len, changes) = match pick {
                        Pick::Stop => break,
                        Pick::Skip => {
                            at += 1;
                            continue;
                        }
                        Pick::Ask(cdo, len, changes) => (cdo, len, changes),
                    };
                    let last = at + 1 == len;
                    // A file system that declined the mount (such as `fastfat.sys`) may
                    // replace `real->Vpb` with a fresh block and free the previous one,
                    // so reload `real_dev.vpb()` on every iteration rather than reusing the
                    // block pointer captured before the walk.
                    let vpb = real_dev.vpb();
                    let step = ke::seh::drop_on_unwind(DeviceRefGuard(cdo), |cdo_guard| {
                        let cdo = cdo_guard.0;
                        let (answer, information) = ask(cdo, target, vpb, allow_raw);
                        status = answer;
                        trace(format_args!(
                            "{real:p}: file system {cdo:p} answered {:#x}",
                            answer as u32
                        ));
                        let changed = DATABASE.lock().changes != changes;
                        match rules::next(answer as u32, information, changed, allow_raw, last) {
                            Next::Mounted => Step::Mounted,
                            Next::LoadFileSystem => {
                                let load_status = load_file_system(cdo);
                                trace(format_args!(
                                    "{real:p}: recognizer {cdo:p} load_file_system -> {:#x}",
                                    load_status as u32
                                ));
                                if nt_success(load_status) || DATABASE.lock().changes != changes {
                                    Step::Continue(0)
                                } else {
                                    Step::Continue(at + 1)
                                }
                            }
                            Next::Next => Step::Continue(at + 1),
                            Next::Restart => Step::Continue(0),
                            Next::Raw => Step::Continue(len - 1),
                            Next::Stop => Step::Break,
                        }
                    });
                    match step {
                        Step::Mounted => {
                            super::mount::mounted_by(real, target, raw_block, last);
                            break;
                        }
                        Step::Continue(next_at) => at = next_at,
                        Step::Break => break,
                    }
                }
                status
            },
        )
    }
}

/// Send the file system whose control device is `cdo` the request to
/// mount `vpb`'s volume, whose device stack's top is `target`, and wait
/// for its answer. Returns the status, and the information the file
/// system returned with it if it pended the request (Windows reads it
/// only then).
///
/// # Safety
/// `cdo` is counted; `target` and `vpb` are live.
unsafe fn ask(
    cdo: *mut DEVICE_OBJECT,
    target: *mut DEVICE_OBJECT,
    vpb: *mut VPB,
    allow_raw: bool,
) -> (NTSTATUS, usize) {
    // SAFETY: per the contract; the event and the status block live on
    // this stack until the request has completed, which is waited for.
    unsafe {
        let top = device::IoGetAttachedDeviceReference(cdo);
        if top.is_null() {
            return (STATUS_NO_SUCH_DEVICE, 0);
        }
        ke::seh::drop_on_unwind(ObRef::<DEVICE_OBJECT>::adopt_typed(top), |top_guard| {
            let top_dev = device::DevPtr::from_ref(top_guard);
            let target_dev = device::DevPtr::from_raw(target);
            let top = top_dev.as_ptr();
            let mut event = core::mem::zeroed::<KEVENT>();
            ke::wait::init_event_raw(&raw mut event, crate::ke::EventKind::Notification, false);
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            let stack_size = target_dev
                .stack_size()
                .checked_add(top_dev.stack_size())
                .filter(|&n| n < i8::MAX)
                .unwrap_or(i8::MAX - 1);
            let Some(req) = irp::DrvIrp::try_from_driver(irp::alloc(stack_size)) else {
                return (STATUS_INSUFFICIENT_RESOURCES, 0);
            };
            req.set_flags(IRP_MOUNT_COMPLETION | IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO);
            req.set_requestor_mode(crate::svc::capture::PreviousMode::Kernel);
            req.set_user_event(&raw mut event);
            req.set_user_iosb(&raw mut iosb);
            req.bind_current_thread();
            let location = req
                .next_location()
                .expect("fresh mount IRP has a stack location");
            location.set_major_function(IRP_MJ_FILE_SYSTEM_CONTROL);
            location.set_minor_function(IRP_MN_MOUNT_VOLUME);
            location.set_flags(if allow_raw { SL_ALLOW_RAW_MOUNT } else { 0 });
            location.set_parameters([vpb.addr() as u64, target.addr() as u64, 0, 0]);
            let mut status = irp::IofCallDriver(top, req.as_ptr());
            let mut information = 0;
            if status == STATUS_PENDING {
                ke::wait::wait(Some((&raw mut event).cast()), None);
                status = iosb.Status;
                information = iosb.Information;
            }
            (status, information)
        })
    }
}

/// Send `IRP_MJ_FILE_SYSTEM_CONTROL` / `IRP_MN_LOAD_FILE_SYSTEM` to a
/// recognizer control device (`fs_rec.sys`) after it answered
/// `STATUS_FS_DRIVER_REQUIRED` to a mount request.
///
/// # Safety
/// `cdo` is counted and live. Called at `PASSIVE_LEVEL`.
unsafe fn load_file_system(cdo: *mut DEVICE_OBJECT) -> NTSTATUS {
    // SAFETY: per the contract; event and status block outlive the wait.
    unsafe {
        let top = device::IoGetAttachedDeviceReference(cdo);
        if top.is_null() {
            return STATUS_NO_SUCH_DEVICE;
        }
        ke::seh::drop_on_unwind(ObRef::<DEVICE_OBJECT>::adopt_typed(top), |top_guard| {
            let top_dev = device::DevPtr::from_ref(top_guard);
            let top = top_dev.as_ptr();
            let mut event = core::mem::zeroed::<KEVENT>();
            ke::wait::init_event_raw(&raw mut event, crate::ke::EventKind::Notification, false);
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            let Some(req) = irp::DrvIrp::try_from_driver(irp::alloc(top_dev.stack_size().max(1)))
            else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            req.set_flags(IRP_MOUNT_COMPLETION | IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO);
            req.set_requestor_mode(crate::svc::capture::PreviousMode::Kernel);
            req.set_user_event(&raw mut event);
            req.set_user_iosb(&raw mut iosb);
            req.bind_current_thread();
            let location = req
                .next_location()
                .expect("fresh load-fs IRP has a stack location");
            location.set_major_function(IRP_MJ_FILE_SYSTEM_CONTROL);
            location.set_minor_function(IRP_MN_LOAD_FILE_SYSTEM);
            let mut status = irp::IofCallDriver(top, req.as_ptr());
            if status == STATUS_PENDING {
                ke::wait::wait(Some((&raw mut event).cast()), None);
                status = iosb.Status;
            }
            status
        })
    }
}

/// [`IoGetTopLevelIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogettoplevelirp):
/// the running thread's `ETHREAD.TopLevelIrp`.
pub extern "C" fn IoGetTopLevelIrp() -> *mut IRP {
    let slot = ke::thread::object_field::<*mut IRP>(ke::thread::current(), TOP_LEVEL_IRP);
    // SAFETY: a field of the running thread's block.
    unsafe { slot.read() }
}

/// [`IoSetTopLevelIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosettoplevelirp).
///
/// # Safety
/// Any value: the slot is the file system's to interpret.
pub unsafe extern "C" fn IoSetTopLevelIrp(value: *mut IRP) {
    let slot = ke::thread::object_field::<*mut IRP>(ke::thread::current(), TOP_LEVEL_IRP);
    // SAFETY: a field of the running thread's block.
    unsafe { slot.write(value) };
}

/// [`IoGetDeviceToVerify`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdevicetoverify):
/// the device `IoSetDeviceToVerify` or `IoSetHardErrorOrVerifyDevice`
/// left on `thread`.
///
/// # Safety
/// `thread` is a live thread.
pub unsafe extern "C" fn IoGetDeviceToVerify(
    thread: *mut ke::thread::Thread,
) -> *mut DEVICE_OBJECT {
    let slot = ke::thread::object_field::<*mut DEVICE_OBJECT>(thread, DEVICE_TO_VERIFY);
    // SAFETY: per the contract.
    unsafe { slot.read() }
}

/// [`IoSetDeviceToVerify`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetdevicetoverify).
///
/// # Safety
/// `thread` is a live thread.
pub unsafe extern "C" fn IoSetDeviceToVerify(
    thread: *mut ke::thread::Thread,
    device: *mut DEVICE_OBJECT,
) {
    let slot = ke::thread::object_field::<*mut DEVICE_OBJECT>(thread, DEVICE_TO_VERIFY);
    // SAFETY: per the contract.
    unsafe { slot.write(device) };
}

/// [`IoIsSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosystemthread):
/// `KTHREAD.SystemThread`.
///
/// # Safety
/// `thread` is a live thread.
pub unsafe extern "C" fn IoIsSystemThread(thread: *mut ke::thread::Thread) -> u8 {
    let flags = ke::thread::object_field::<u32>(thread, MISC_FLAGS);
    // SAFETY: per the contract.
    u8::from(unsafe { flags.read() } & MISC_FLAG_SYSTEM_THREAD != 0)
}

/// [`IoIsOperationSynchronous`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iooperationsynchronous):
/// as the pinned kernel decides it: a file opened for synchronous I/O
/// or a synchronous call, unless the request is asynchronous paging
/// I/O; or synchronous paging I/O.
///
/// # Safety
/// `request` is a live IRP whose current location has a file object.
pub unsafe extern "C" fn IoIsOperationSynchronous(request: *mut IRP) -> u8 {
    // SAFETY: per the contract.
    let req = unsafe { irp::DrvIrp::from_driver(request) };
    let flags = req.flags();
    let file = req
        .current_location()
        .expect("IoIsOperationSynchronous IRP has a current stack location")
        .file_object();
    // SAFETY: per the contract; `file` is a live `FILE_OBJECT`.
    let synchronous = unsafe {
        (*file).Flags.load(core::sync::atomic::Ordering::Acquire) & FO_SYNCHRONOUS_IO != 0
    } || flags & IRP_SYNCHRONOUS_API != 0;
    let paging = flags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO);
    u8::from(
        (synchronous || paging == IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)
            && paging != IRP_PAGING_IO,
    )
}

/// [`IoGetRelatedDeviceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetrelateddeviceobject).
///
/// # Safety
/// `file` is a live file object.
pub unsafe extern "C" fn IoGetRelatedDeviceObject(file: *mut FILE_OBJECT) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract.
    unsafe { super::file::related_device(file) }
}
