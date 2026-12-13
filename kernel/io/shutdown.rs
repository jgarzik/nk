//! Shutdown notification: the devices whose drivers asked for an
//! `IRP_MJ_SHUTDOWN` before the machine goes off.
//!
//! Two queues, as Windows keeps them. The first is told before the file
//! systems are shut down, the last-chance queue after. Between them each
//! file system registered on the disk, CD-ROM and tape queues is sent
//! its `IRP_MJ_SHUTDOWN` (Windows' `IopShutdownBaseFileSystems`), and
//! from then on nothing is mounted. Windows' `PopGracefulShutdown`
//! waits for the cache manager's lazy writer right after this step
//! (`CcWaitForCurrentLazyWriterActivity`): the place for NK's cache
//! manager to do the same is the end of `shutdown_file_systems`.
//! Each queue is sent newest registration first, to the top of the
//! registered device's stack, one request at a time and waited for.

pub(super) use super::stack;
pub(super) use crate::kcore::spinlock::{Rank, SpinLock};
pub(super) use crate::object::object::ObRef;
use alloc::vec::Vec;
use nk_ntabi::io::{DEVICE_OBJECT, IRP_MJ_SHUTDOWN};
use nk_ntabi::status::*;

/// `DO_SHUTDOWN_REGISTERED`: the device is in a shutdown queue.
pub(crate) const DO_SHUTDOWN_REGISTERED: u32 = 0x0000_0800;

type ShutdownQueues = (Vec<ObRef<DEVICE_OBJECT>>, Vec<ObRef<DEVICE_OBJECT>>);

/// The queues: (before the file systems, last chance), oldest first.
/// Each entry owns one OB reference on the registered `DEVICE_OBJECT`.
static QUEUES: SpinLock<ShutdownQueues> = SpinLock::new(Rank::TableLeaf, (Vec::new(), Vec::new()));

/// Queue `device`; its driver is sent a shutdown request.
///
/// # Safety
/// `device` is a live device object.
pub(super) unsafe fn register(device: *mut DEVICE_OBJECT, last_chance: bool) -> NTSTATUS {
    // SAFETY: `device` is a live object; the queue holds this reference until unregister/shutdown.
    let dev_ref = unsafe { ObRef::<DEVICE_OBJECT>::new_typed(device) };
    let reserved = {
        let mut queues = QUEUES.lock();
        let queue = if last_chance {
            &mut queues.1
        } else {
            &mut queues.0
        };
        if queue.try_reserve(1).is_err() {
            false
        } else {
            // SAFETY: `device` is a live `DEVICE_OBJECT` referenced by `dev_ref`.
            unsafe { super::device::set_device_flags(device, DO_SHUTDOWN_REGISTERED) };
            queue.push(dev_ref);
            true
        }
    };
    if reserved {
        STATUS_SUCCESS
    } else {
        STATUS_INSUFFICIENT_RESOURCES
    }
}

/// Remove `dev` from both shutdown notification queues and clear
/// `DO_SHUTDOWN_REGISTERED`.
pub(crate) fn unregister(dev: &super::device::DevPtr<'_>) {
    let device = dev.as_ptr();
    // Pop matching queue entries one at a time and drop each `ObRef` outside
    // `QUEUES` without heap allocation.
    loop {
        let removed = {
            let mut queues = QUEUES.lock();
            let entry = queues
                .0
                .iter()
                .position(|d| d.as_ptr() == device)
                .map(|i| queues.0.remove(i))
                .or_else(|| {
                    queues
                        .1
                        .iter()
                        .position(|d| d.as_ptr() == device)
                        .map(|i| queues.1.remove(i))
                });
            if entry.is_none() {
                // Clear `DO_SHUTDOWN_REGISTERED` INSIDE `QUEUES` so a concurrent
                // `IoRegisterShutdownNotification` cannot have its flag wiped.
                // SAFETY: `dev` guarantees `device` is a live `DEVICE_OBJECT`.
                unsafe { super::device::clear_device_flags(device, DO_SHUTDOWN_REGISTERED) };
            }
            entry
        };
        let Some(entry) = removed else {
            break;
        };
        drop(entry);
    }
}

/// Send each base file system's control device, at the top of its
/// stack, its shutdown request, waiting for each; from then on no
/// volume mounts (`io::fs`).
fn shutdown_file_systems() {
    super::fs::stop_mounting();
    let mut sent = Vec::new();
    while let Some(device) = super::fs::next_base(&sent) {
        sent.push(device.addr());
        // SAFETY: `next_base` counted the device for this.
        let (status, _) =
            unsafe { stack::send_synchronous(device, IRP_MJ_SHUTDOWN, 0, [0; 4], None) };
        super::fs::trace(format_args!(
            "file system {device:p} shut down: {:#x}",
            status.cast_unsigned()
        ));
        // SAFETY: as above.
        unsafe { super::device::dereference(device) };
    }
    // What the file systems left dirty is written now, as Windows waits
    // for the lazy writer here.
    crate::cache::lazy::shutdown_flush();
}

/// Send every registered device its shutdown request: the first queue,
/// then the file systems, then the last-chance queue. A queued device
/// leaves its queue as it is sent, and its reference is given up
/// after. Called at `PASSIVE_LEVEL` by whatever ends a run.
pub(crate) fn shutdown_system() {
    for last_chance in [false, true] {
        if last_chance {
            shutdown_file_systems();
        }
        loop {
            // One at a time, newest first; the lock is not held across
            // a driver's dispatch routine.
            let next = {
                let mut queues = QUEUES.lock();
                let popped = if last_chance {
                    queues.1.pop()
                } else {
                    queues.0.pop()
                };
                if let Some(ref dev) = popped
                    && !queues.0.iter().any(|d| d.as_ptr() == dev.as_ptr())
                    && !queues.1.iter().any(|d| d.as_ptr() == dev.as_ptr())
                {
                    // SAFETY: `dev` is pinned by the queue's reference.
                    unsafe {
                        super::device::clear_device_flags(dev.as_ptr(), DO_SHUTDOWN_REGISTERED)
                    };
                }
                popped
            };
            let Some(device) = next else { break };
            // SAFETY: the queue's `ObRef`, now ours, keeps the device alive.
            let (status, _) = unsafe {
                stack::send_synchronous(device.as_ptr(), IRP_MJ_SHUTDOWN, 0, [0; 4], None)
            };
            if !nt_success(status) {
                kprintln!(
                    "io: a device's shutdown request failed: {:#010x}",
                    status.cast_unsigned()
                );
            }
            drop(device);
        }
    }
}
