//! WDK driver DDI exports extracted from `kernel/process/silo.rs`.

#![allow(non_snake_case)]

use super::super::silo::*;
use crate::kcore::seh::{self};
use crate::kcore::thread;
use crate::lib::process::silo::Slots;
use crate::memory::pool;
use crate::object::object;
use core::ffi::c_void;
use nk_ntabi::silo::{SILO_MONITOR_REGISTRATION, THREAD_NOT_ATTACHED};
use nk_ntabi::status::*;

/// [`PsAttachSiloToCurrentThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psattachsilotocurrentthread):
/// attach the calling thread to `silo` and return what it was attached
/// to, for [`PsDetachSiloFromCurrentThread`] to put back. A thread
/// attached to nothing, which is how a thread starts, returns Windows'
/// mark for that (-3), not a silo.
///
/// # Safety
/// `silo` is null (host silo) or a valid silo pointer per the WDK contract.
pub(crate) unsafe extern "C" fn PsAttachSiloToCurrentThread(silo: *mut c_void) -> *mut c_void {
    // SAFETY: a pointer-aligned field of the running thread's block,
    // which only the thread itself reads and writes.
    unsafe { attached().replace(silo) }
}

/// [`PsDetachSiloFromCurrentThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psdetachsilofromcurrentthread):
/// put back what [`PsAttachSiloToCurrentThread`] returned.
///
/// # Safety
/// `previous` is the exact token returned by the matching
/// [`PsAttachSiloToCurrentThread`] call on this thread.
pub(crate) unsafe extern "C" fn PsDetachSiloFromCurrentThread(previous: *mut c_void) {
    // SAFETY: as in `PsAttachSiloToCurrentThread`.
    unsafe { attached().write(previous) };
}

/// `PsGetCurrentSilo`: return the current thread's active silo (null for host).
#[deprecated(note = "NT export shim; interior code must call `process::silo::current_silo`")]
pub(crate) extern "C" fn PsGetCurrentSilo() -> *mut c_void {
    current_silo()
}

/// [`PsGetCurrentServerSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentserversilo):
/// the server silo the calling thread is in, or null in none: the
/// process's (`EPROCESS.ServerSilo`) for a thread attached to nothing,
/// none for a thread attached to the host silo. Windows also answers
/// null from an interrupt or a DPC routine, where the thread is
/// anybody's; that is the answer here in any case.
pub(crate) extern "C" fn PsGetCurrentServerSilo() -> *mut c_void {
    let Some(cur) = thread::CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    // SAFETY: `cur` is the running thread; its `Silo` slot is thread-local.
    let silo = unsafe { attached_for(&cur).read() };
    if silo.addr() == THREAD_NOT_ATTACHED {
        return process_server_silo(&cur, "PsGetCurrentServerSilo");
    }
    if !silo.is_null() {
        no_such_silo("PsGetCurrentServerSilo", silo.addr());
    }
    silo
}

/// [`PsIsHostSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psishostsilo):
/// the host silo is the null one.
pub(crate) extern "C" fn PsIsHostSilo(silo: *mut c_void) -> u8 {
    u8::from(silo.is_null())
}

/// `PsGetSiloIdentifier`: numeric identifier of `silo` (0 for the host silo).
pub(crate) extern "C" fn PsGetSiloIdentifier(silo: *mut c_void) -> u32 {
    if !silo.is_null() {
        no_such_silo("PsGetSiloIdentifier", silo.addr());
    }
    0
}

/// `PsGetEffectiveServerSilo`: return the server silo governing `silo`
/// (`rdbss.sys`). NK has only the host silo (`null`).
pub(crate) extern "C" fn PsGetEffectiveServerSilo(silo: *mut c_void) -> *mut c_void {
    if !silo.is_null() {
        no_such_silo("PsGetEffectiveServerSilo", silo.addr());
    }
    core::ptr::null_mut()
}

/// `PsGetThreadServerSilo`: return the server silo of `_thread` (`hvsocket.sys`).
/// `_thread` is unused because NK has only the host silo (`null`).
pub(crate) extern "C" fn PsGetThreadServerSilo(
    _thread: *mut crate::kcore::thread::Thread,
) -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsGetSiloContainerId`: return the container GUID of `silo` (`hvsocket.sys`;
/// the host silo's container GUID is all zeros).
pub(crate) extern "C" fn PsGetSiloContainerId(silo: *mut c_void) -> *const [u8; 16] {
    if !silo.is_null() {
        no_such_silo("PsGetSiloContainerId", silo.addr());
    }
    &raw const HOST_CONTAINER_ID
}

/// [`PsGetJobSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetjobsilo):
/// the silo a job is, or is nested in. NK's jobs are in no silo, and for
/// such a job Windows answers `STATUS_JOB_NO_CONTAINER` and writes
/// nothing; for no job, `STATUS_INVALID_PARAMETER`. As in Windows, the
/// object is not asked whether it is a job.
///
/// # Safety
/// None of its own: neither pointer is read or written. It is unsafe as
/// every export that takes a pointer is.
pub(crate) unsafe extern "C" fn PsGetJobSilo(
    job: *mut c_void,
    _silo: *mut *mut c_void,
) -> NTSTATUS {
    if job.is_null() {
        STATUS_INVALID_PARAMETER
    } else {
        STATUS_JOB_NO_CONTAINER
    }
}

/// [`PsGetJobServerSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetjobserversilo):
/// the server silo a job runs in. With no silos that is the host's, which
/// a null pointer stands for. For no job Windows writes the same null
/// and answers `STATUS_INVALID_PARAMETER`; so does this.
///
/// # Safety
/// `silo` is writable.
pub(crate) unsafe extern "C" fn PsGetJobServerSilo(
    job: *mut c_void,
    silo: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { silo.write_unaligned(core::ptr::null_mut()) };
    if job.is_null() {
        STATUS_INVALID_PARAMETER
    } else {
        STATUS_SUCCESS
    }
}

/// `PsGetJobProperty`: retrieve a property previously attached to `job` under
/// `key`, or null if absent.
pub(crate) extern "C" fn PsGetJobProperty(job: *mut c_void, key: *const c_void) -> *mut c_void {
    get_property(job.addr(), key.addr())
}

/// `PsSetJobProperty`: attach or remove (`value == null`) a property on `job`.
///
/// # Safety
/// `value` is null or a live OB-managed object that the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsSetJobProperty(
    job: *mut c_void,
    key: *const c_void,
    value: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_property(job, key, value) }
}

/// `PsGetThreadProperty`: retrieve a property previously attached to `thread`
/// under `key`, or null if absent.
pub(crate) extern "C" fn PsGetThreadProperty(
    thread: *mut crate::kcore::thread::Thread,
    key: *const c_void,
    flags: u32,
) -> *mut c_void {
    if flags & !1 != 0 {
        return core::ptr::null_mut();
    }
    get_property(thread.addr(), key.addr())
}

/// `PsSetThreadProperty`: attach or remove (`value == null`) a property on
/// `thread`.
///
/// # Safety
/// `value` is null or a live OB-managed object that the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsSetThreadProperty(
    thread: *mut crate::kcore::thread::Thread,
    key: *const c_void,
    value: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_property(thread.cast(), key, value) }
}

/// [`PsCreateSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pscreatesilocontext):
/// a context of `size` bytes for `silo`, an object with one reference,
/// the caller's ([`PsDereferenceSiloContext`]). `cleanup`, if any, is
/// called with the context when the last reference goes. The pool is
/// `PagedPool` or `NonPagedPoolNx` and decides the object's type, as
/// on Windows; any other is `STATUS_INVALID_PARAMETER`. NK's pool does
/// not page either kind out.
///
/// # Safety
/// `context` points to room for a pointer; `cleanup` is null or a
/// routine that may be called with the context.
pub(crate) unsafe extern "C" fn PsCreateSiloContext(
    silo: *mut c_void,
    size: u32,
    pool_type: u32,
    cleanup: *mut c_void,
    context: *mut *mut c_void,
) -> NTSTATUS {
    let ty = match pool_type {
        PAGED_POOL => &object::SILO_CONTEXT_PAGED_TYPE,
        NON_PAGED_POOL_NX => &object::SILO_CONTEXT_NONPAGED_TYPE,
        _ => return STATUS_INVALID_PARAMETER,
    };
    let Some(body) = object::create(ty, size as usize) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `body` is a fresh silo context object with `CONTEXT_RECORD` front space.
    let rec_ptr = unsafe { object::own_record(body) }.cast::<ContextRecord>();
    // SAFETY: `rec_ptr` points to the exclusive, uninitialized `ContextRecord` of `body`.
    unsafe {
        rec_ptr.write(ContextRecord {
            silo,
            cleanup: cleanup.addr(),
        });
    }
    // SAFETY: caller guarantees `context` points to writable room for a pointer.
    unsafe { context.write_unaligned(body.cast()) };
    STATUS_SUCCESS
}

/// [`PsDereferenceSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psdereferencesilocontext):
/// give up a reference to a context.
///
/// # Safety
/// `context` is a silo context the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsDereferenceSiloContext(context: *mut c_void) {
    // SAFETY: per the contract, adopts and drops the caller's silo context reference.
    drop(unsafe { object::ObRef::adopt(context.cast()) });
}

/// [`PsReferenceSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psreferencesilocontext):
/// take another reference to a context.
///
/// # Safety
/// `context` is a silo context the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsReferenceSiloContext(context: *mut c_void) {
    // SAFETY: per the contract, takes a new counted reference for the caller.
    let _ = unsafe { object::ObRef::new(context.cast()) }.into_raw();
}

/// [`PsAllocSiloContextSlot`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psallocsilocontextslot):
/// a slot number, the lowest free one. Without one left,
/// `STATUS_INSUFFICIENT_RESOURCES`, and nothing is written.
///
/// # Safety
/// `slot` points to room for a 32-bit number.
pub(crate) unsafe extern "C" fn PsAllocSiloContextSlot(
    _reserved: usize,
    slot: *mut u32,
) -> NTSTATUS {
    let allocated = HOST.lock().slots.allocate();
    match allocated {
        Some(number) => {
            // SAFETY: per the contract.
            unsafe { slot.write_unaligned(number) };
            STATUS_SUCCESS
        }
        None => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// [`PsFreeSiloContextSlot`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psfreesilocontextslot):
/// give a slot number back. `STATUS_INVALID_PARAMETER` for a number
/// that is not an allocated slot. What the host silo holds in the slot
/// stays there, as on Windows, where only silos that are jobs are
/// looked at: a driver empties its slots first.
pub(crate) extern "C" fn PsFreeSiloContextSlot(slot: u32) -> NTSTATUS {
    if HOST.lock().slots.free(slot) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// [`PsInsertPermanentSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psinsertpermanentsilocontext):
/// put a context in a slot of the host silo, to stay. The storage
/// takes a reference of its own.
///
/// | Refusal | Status |
/// | --- | --- |
/// | the context was made for another silo | `STATUS_INVALID_PARAMETER` |
/// | no such slot number | `STATUS_INVALID_PARAMETER` |
/// | the slot holds a context already | `STATUS_NOT_SUPPORTED` |
///
/// A slot number that was never allocated stops the system, as
/// Windows' fast fail does (`0x139`).
///
/// # Safety
/// `context` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsInsertPermanentSiloContext(
    silo: *mut c_void,
    slot: u32,
    context: *mut c_void,
) -> NTSTATUS {
    if !silo.is_null() {
        no_such_silo("PsInsertPermanentSiloContext", silo.addr());
    }
    let body = context.cast::<u8>();
    // SAFETY: caller guarantees `context` is a live OB-managed object.
    if unsafe { is_context(body) } {
        // SAFETY: `body` is a silo context with a `ContextRecord` prefix.
        let rec_ptr = unsafe { object::own_record(body) }.cast::<ContextRecord>();
        // SAFETY: `PsCreateSiloContext` initialized this `ContextRecord`.
        let rec_silo = unsafe { (*rec_ptr).silo };
        if !rec_silo.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if !Slots::exists(slot) {
        return STATUS_INVALID_PARAMETER;
    }
    // The storage's reference, taken before the context can be found
    // there and dropped outside `HOST` if the slot is already occupied.
    // SAFETY: per the contract.
    let owned = unsafe { object::ObRef::new(body) };
    let rejected = {
        let mut host = HOST.lock();
        if !host.slots.allocated(slot) {
            crate::debug::bugcheck(format_args!(
                "0x00000139 KERNEL_SECURITY_CHECK_FAILURE: a silo context for slot {slot}, \
                 which is not allocated (parameters 0x5, 0, 0, 0)"
            ));
        }
        let held = &mut host.contexts[slot as usize];
        if held.is_none() {
            *held = Some(owned);
            None
        } else {
            Some(owned)
        }
    };
    if let Some(unused) = rejected {
        drop(unused);
        STATUS_NOT_SUPPORTED
    } else {
        STATUS_SUCCESS
    }
}

/// [`PsGetPermanentSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetpermanentsilocontext):
/// the context in a slot of the host silo. No reference is taken: the
/// context is there to stay. The caller's pointer is set to null
/// first, whatever follows: `STATUS_INVALID_PARAMETER` for no such
/// slot number, `STATUS_NOT_FOUND` for an empty slot.
///
/// # Safety
/// `context` points to room for a pointer.
pub(crate) unsafe extern "C" fn PsGetPermanentSiloContext(
    silo: *mut c_void,
    slot: u32,
    context: *mut *mut c_void,
) -> NTSTATUS {
    if !silo.is_null() {
        no_such_silo("PsGetPermanentSiloContext", silo.addr());
    }
    // SAFETY: per the contract.
    unsafe { context.write_unaligned(core::ptr::null_mut()) };
    if !Slots::exists(slot) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(held) = HOST.lock().contexts[slot as usize]
        .as_ref()
        .map(object::ObRef::cast::<c_void>)
    else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: per the contract.
    unsafe { context.write_unaligned(held) };
    STATUS_SUCCESS
}

/// [`PsRegisterSiloMonitor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psregistersilomonitor):
/// make a monitor from a registration and give it a slot of its own.
/// Nothing is called until the monitor is started.
///
/// | Refusal | Status |
/// | --- | --- |
/// | version 0; no component name, or an empty one; neither callback | `STATUS_INVALID_PARAMETER` |
/// | the calling thread is not in the host silo | `STATUS_PRIVILEGE_NOT_HELD` |
/// | no memory, or no slot left | `STATUS_INSUFFICIENT_RESOURCES` |
///
/// # Safety
/// `registration` points to a `SILO_MONITOR_REGISTRATION`; `monitor`
/// points to room for a pointer.
pub(crate) unsafe extern "C" fn PsRegisterSiloMonitor(
    registration: *const SILO_MONITOR_REGISTRATION,
    monitor: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `registration` points to a readable `SILO_MONITOR_REGISTRATION`.
    let reg = unsafe { registration.read_unaligned() };
    let version = reg.Version;
    let monitor_host = reg.MonitorHost != 0;
    let name = reg.ComponentName;
    let create = reg.CreateCallback.addr();
    let terminate = reg.TerminateCallback.addr();
    let named = if !name.is_null() {
        let len_slot = name
            .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::io::UNICODE_STRING, Length))
            .cast::<u16>();
        // SAFETY: non-null `ComponentName` points to a readable `UNICODE_STRING`.
        unsafe { len_slot.read_unaligned() != 0 }
    } else {
        false
    };
    if version == 0 || !named || (create == 0 && terminate == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if !current_silo().is_null() {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    let Some(slot) = HOST.lock().slots.allocate() else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(new) = pool::PoolBox::try_new(
        MONITOR_TAG,
        Monitor {
            started: false,
            monitor_host,
            slot,
            create,
            terminate,
        },
    ) else {
        let _ = HOST.lock().slots.free(slot);
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: caller guarantees `monitor` points to writable room for a pointer.
    unsafe { monitor.write_unaligned(new.into_raw().cast()) };
    STATUS_SUCCESS
}

/// [`PsGetSiloMonitorContextSlot`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilomonitorcontextslot):
/// the slot a monitor was given.
///
/// # Safety
/// `monitor` came from [`PsRegisterSiloMonitor`].
pub(crate) unsafe extern "C" fn PsGetSiloMonitorContextSlot(monitor: *mut c_void) -> u32 {
    let slot_ptr = monitor
        .cast::<Monitor>()
        .wrapping_byte_add(core::mem::offset_of!(Monitor, slot))
        .cast::<u32>();
    // SAFETY: caller guarantees `monitor` came from `PsRegisterSiloMonitor`; `slot` is immutable.
    unsafe { slot_ptr.read() }
}

/// [`PsStartSiloMonitor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psstartsilomonitor):
/// tell a monitor of the silos there are. A monitor that watches the
/// host has its create callback called for the host silo, then and
/// there, on the calling thread; no other silo exists to tell it of.
///
/// As Windows 10 does it: a monitor already started, or one without a
/// create callback, is left as it is, with success; and if the create
/// callback fails, the terminate callback, if there is one, is called
/// to undo it, the monitor is not started, and the callback's status
/// is returned.
///
/// # Safety
/// `monitor` came from [`PsRegisterSiloMonitor`]; the caller is at
/// `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn PsStartSiloMonitor(monitor: *mut c_void) -> NTSTATUS {
    let monitor = monitor.cast::<Monitor>();
    seh::drop_on_unwind(MONITORS.lock(), |_guard| {
        // SAFETY: `monitor` came from `PsRegisterSiloMonitor` and is serialized by `MONITORS`.
        let Monitor {
            started,
            monitor_host,
            create,
            terminate,
            ..
        } = unsafe { monitor.read() };
        if started || create == 0 {
            STATUS_SUCCESS
        } else {
            let created = if monitor_host {
                // SAFETY: `create` is the driver's callback; `MONITORS` is held under `drop_on_unwind`.
                unsafe { call_monitor(create) }
            } else {
                STATUS_SUCCESS
            };
            if created >= 0 {
                // SAFETY: `MONITORS` serializes writes to `monitor.started`; nothing borrows `monitor`.
                unsafe { (*monitor).started = true };
                STATUS_SUCCESS
            } else {
                if terminate != 0 {
                    // SAFETY: `terminate` is the driver's undo callback; `MONITORS` is held under `drop_on_unwind`.
                    unsafe { call_monitor(terminate) };
                }
                created
            }
        }
    })
}

/// [`PsUnregisterSiloMonitor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psunregistersilomonitor):
/// end a monitor. One that was started and watches the host has its
/// terminate callback called for the host silo. Then, the lock let go,
/// the host silo gives up what it holds in the monitor's slot, the
/// slot is freed, and the monitor is gone.
///
/// # Safety
/// `monitor` came from [`PsRegisterSiloMonitor`] and is not used
/// again; the caller is at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn PsUnregisterSiloMonitor(monitor: *mut c_void) {
    let monitor = monitor.cast::<Monitor>();
    let (monitor_host, slot) = seh::drop_on_unwind(MONITORS.lock(), |_guard| {
        // SAFETY: `monitor` came from `PsRegisterSiloMonitor` and is serialized by `MONITORS`.
        let Monitor {
            started,
            monitor_host,
            slot,
            terminate,
            ..
        } = unsafe { monitor.read() };
        if started {
            // SAFETY: `MONITORS` serializes writes to `monitor.started`; nothing borrows `monitor`.
            unsafe { (*monitor).started = false };
            if terminate != 0 && monitor_host {
                // SAFETY: `terminate` is the driver's callback; `MONITORS` is held under `drop_on_unwind`.
                unsafe { call_monitor(terminate) };
            }
        }
        (monitor_host, slot)
    });
    if monitor_host {
        let held = HOST.lock().contexts[slot as usize].take();
        // Drop the storage's reference outside `HOST` because the context's
        // cleanup routine may run.
        drop(held);
    }
    let was_allocated = HOST.lock().slots.free(slot);
    debug_assert!(was_allocated);
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { pool::PoolBox::<Monitor>::from_raw(monitor.cast()) });
}

/// [`IoGetSiloParameters`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetsiloparameters):
/// return the `IO_DRIVER_CREATE_CONTEXT` silo parameters attached to
/// `file_object` (`mup.sys`). In NK's host silo, no server-silo override is
/// attached, so this returns null.
pub(crate) extern "C" fn IoGetSiloParameters(
    _file_object: *mut nk_ntabi::io::FILE_OBJECT,
) -> *mut core::ffi::c_void {
    core::ptr::null_mut()
}
