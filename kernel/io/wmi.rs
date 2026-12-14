//! WMI device registration, GUID tracking, and IRP_MJ_SYSTEM_CONTROL query
//! delivery (`IoWMIRegistrationControl`, `IoWMI*`, `IoWMIWriteEvent`).
//!
//! The bookkeeping is `nk_tracing::wmi::Registry`, under one lock. The
//! registration request is sent from a system worker thread through the
//! ordinary IRP path. What is and is not done is in
//! `doc/design/tracing.md`.

#![allow(non_snake_case)]

use super::{device, irp};
pub(super) use crate::executive::work;
pub(super) use crate::kcore::{Rank, SpinLock, wait};
pub(super) use crate::memory::pool::{self, PoolBox};
pub(super) use crate::object;
pub(super) use crate::object::object::{ObRef, Opaque};
use alloc::vec::Vec;
pub(super) use core::ffi::c_void;
pub(super) use nk_ntabi::etw::*;
pub(super) use nk_ntabi::ex::{DELAYED_WORK_QUEUE, WORK_QUEUE_ITEM};
pub(super) use nk_ntabi::io::*;
pub(super) use nk_ntabi::ke::LIST_ENTRY;
pub(super) use nk_ntabi::status::*;
use nk_tracing::wmi::{self as rules, Deregistered, Registered, Registry};

/// Registered WMI devices and their owned OB references, kept under [`WMI`].
pub(super) struct WmiState {
    pub(super) registry: Registry,
    devices: Vec<ObRef<DEVICE_OBJECT>>,
}

/// The devices registered, and the requests owed them.
pub(super) static WMI: SpinLock<WmiState> = SpinLock::new(
    Rank::TableLeaf,
    WmiState {
        registry: Registry::new(),
        devices: Vec::new(),
    },
);

/// The one work item that sends the requests: queued when a request
/// comes to wait and no worker is sending (`Registry` says when).
static WORKER: Opaque<WORK_QUEUE_ITEM> = Opaque::new(WORK_QUEUE_ITEM {
    List: LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    },
    WorkerRoutine: crate::kcore::seh::DriverFn::some(send_registrations),
    Parameter: core::ptr::null_mut(),
});

/// Start the worker: Windows sends registration requests from the
/// delayed work queue.
pub(super) fn start_worker() {
    // SAFETY: the item is on no queue: the registry starts a worker only
    // when none is at work or queued.
    unsafe { work::queue_raw(WORKER.as_ptr(), DELAYED_WORK_QUEUE) };
}

/// Pool tag of the buffer a driver writes its registration into.
pub(super) const TAG: u32 = u32::from_le_bytes(*b"WmiD");
/// The size of the first buffer offered, as on Windows.
const FIRST_BUFFER: usize = 0x2000;
/// What a driver reports as written when all it wrote is the size it
/// needs.
pub(super) const NEEDED_ONLY: usize = size_of::<u32>();

/// The worker's routine: send every request that waits.
///
/// # Safety
/// Called as a work routine.
unsafe extern "C" fn send_registrations(_: *mut c_void) {
    loop {
        let next = {
            let mut wmi = WMI.lock();
            wmi.registry.next_work().and_then(|work| {
                let dev = wmi
                    .devices
                    .iter()
                    .find(|d| d.as_ptr().addr() == work.device)
                    .cloned()?;
                Some((dev, work.update))
            })
        };
        let Some((dev, update)) = next else {
            return;
        };
        let addr = dev.as_ptr().addr();
        ask(&dev, update);
        // Release the worker's `ObRef<DEVICE_OBJECT>` before clearing `busy`,
        // so `deregister()` cannot return `STATUS_SUCCESS` while this worker
        // still holds a live device reference.
        drop(dev);
        WMI.lock().registry.work_done(addr);
    }
}

/// Ask `device` for its registration, as Windows does: the newer
/// request first, the older if the driver fails that; a larger buffer
/// when the driver says how large. The answer is checked and let go:
/// with no consumer, nothing would ever read it.
///
/// One rule is NK's own: a driver that asks for a buffer no larger than
/// the one it was given is not asked again. Windows goes on for ever.
pub(super) fn ask(device: &ObRef<DEVICE_OBJECT>, update: bool) {
    let mut size = FIRST_BUFFER;
    loop {
        // Not zeroed, as on Windows.
        let Ok(mut block) = pool::PoolBlock::try_alloc(size, TAG) else {
            return;
        };
        let buffer = block.as_mut_ptr();
        // SAFETY: `device` owns a live OB reference; the buffer is `size` bytes.
        // A request its driver kept keeps the buffer too: it is left to the
        // driver, and nothing more is asked.
        let answered =
            match unsafe { send(device.as_ptr(), IRP_MN_REGINFO_EX, update, buffer, size) } {
                Some((status, _)) if !nt_success(status) && status != STATUS_BUFFER_TOO_SMALL => {
                    // SAFETY: `device` owns a live OB reference; `IRP_MN_REGINFO_EX` completed so `buffer` is free for retry.
                    unsafe { send(device.as_ptr(), IRP_MN_REGINFO, update, buffer, size) }
                        .map(|(status, written)| (IRP_MN_REGINFO, status, written))
                }
                answer => answer.map(|(status, written)| (IRP_MN_REGINFO_EX, status, written)),
            };
        let Some((minor, status, written)) = answered else {
            let _ = block.into_raw();
            return;
        };
        let needs_more = status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY;
        // The rules run on a copy of what the driver reports written, no
        // more than the buffer holds: the driver has had the buffer's
        // address.
        let length = written.min(size);
        let mut reply: Vec<u8> = Vec::new();
        if reply.try_reserve_exact(length).is_ok() {
            // SAFETY: `length <= size` bytes from `buffer` into `reply` which has reserved `length` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(buffer.cast_const(), reply.as_mut_ptr(), length);
            }
            // SAFETY: all `length` bytes were initialized by `copy_nonoverlapping` above.
            unsafe { reply.set_len(length) };
        }
        drop(block);
        if needs_more {
            let needed = reply
                .first_chunk::<NEEDED_ONLY>()
                .map_or(0, |bytes| u32::from_le_bytes(*bytes) as usize);
            if needed <= size {
                return;
            }
            size = needed;
            continue;
        }
        if nt_success(status)
            && let Some((pdos, guids)) =
                rules::parse_registration(&reply, minor == IRP_MN_REGINFO_EX)
        {
            // The driver referenced each physical device object for
            // WMI, which keeps only the names of the data blocks: the
            // references go back.
            for pdo in pdos {
                // SAFETY: `parse_registration` filtered out null pointers; adopts
                // and drops an object reference the driver took on WMI's behalf.
                drop(unsafe { object::object::ObRef::adopt(pdo as *mut u8) });
            }
            WMI.lock().registry.set_guids(device.as_ptr().addr(), guids);
        }
        return;
    }
}

/// Send one `IRP_MJ_SYSTEM_CONTROL` registration request to `device`
/// and wait for it: the status it completed with and the bytes the
/// driver says it wrote.
///
/// The IRP is built as Windows builds it: a stack location of WMI's own
/// above the driver's, the buffer as the system buffer, the status
/// preset to `STATUS_NOT_SUPPORTED`, a completion routine that takes
/// the IRP back (`FreshIrp::send_sync_completion`). The request goes to
/// the top of the stack the device is in, sized for that stack, and
/// still names the device that registered as its provider: a filter
/// above passes it down.
///
/// # Safety
/// `device` is a live device object; `buffer` is `size` bytes of pool.
pub(super) unsafe fn send(
    device: *mut DEVICE_OBJECT,
    minor: u8,
    update: bool,
    buffer: *mut u8,
    size: usize,
) -> Option<(NTSTATUS, usize)> {
    // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    let held = device::attached_device_ref(&dev);
    let top_ptr = held.as_ptr();
    // SAFETY: `held` keeps `top_ptr` live.
    let top_dev = unsafe { device::DevPtr::from_raw(top_ptr) };
    let Some(req) = irp::FreshIrp::try_new(top_dev.stack_size().saturating_add(1)) else {
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0));
    };
    let view = req.as_view();
    // WMI's own location.
    let _ = view
        .step_to_next_location()
        .expect("WMI IRP has WMI's own stack location");
    // SAFETY: `buffer` is `size` bytes of pool valid until completion.
    unsafe { view.set_system_buffer(buffer.cast()) };
    view.bind_current_thread();
    view.set_status(STATUS_NOT_SUPPORTED);
    let location = view
        .next_location()
        .expect("WMI IRP has a lower stack location");
    location.set_major_function(IRP_MJ_SYSTEM_CONTROL);
    location.set_minor_function(minor);
    // `Parameters.WMI`: ProviderId, DataPath, BufferSize, Buffer.
    location.set_parameters([
        device.addr() as u64,
        u64::from(update),
        size as u64,
        buffer.addr() as u64,
    ]);
    // SAFETY: `top_dev` is kept alive by `held` in `SyncWait`; `buffer` lives until wait ends.
    let wait = match unsafe { req.send_sync_completion(&top_dev, Some(held)) } {
        Ok(w) => w,
        Err(st) => return Some((st, 0)),
    };
    let outcome = wait.wait_outcome();
    Some((outcome.iosb_status, outcome.information))
}

/// `WMIREG_ACTION_*`, and the two flags that go with an action.
pub(super) const REGISTER: u32 = 1;
pub(super) const DEREGISTER: u32 = 2;
pub(super) const REREGISTER: u32 = 3;
pub(super) const UPDATE_GUIDS: u32 = 4;
pub(super) const BLOCK_IRPS: u32 = 5;
/// `WMIREG_FLAG_TRACE_PROVIDER` and the trace-notification bits that go
/// with it: the bits the pinned kernel takes off an action.
pub(super) const TRACE_BITS: u32 = 0x00F1_0000;
pub(super) const FLAG_CALLBACK: u32 = 0x8000_0000;

pub(super) fn register(device: ObRef<DEVICE_OBJECT>) -> NTSTATUS {
    let addr = device.as_ptr().addr();
    // Move `device` into `WMI.devices` on new registration; if already
    // registered, return it out of the lock scope so `ObRef::drop` runs outside
    // `WMI.lock()`.
    let outcome = {
        let mut wmi = WMI.lock();
        match wmi.registry.register(addr) {
            Registered::Exists => Err(device),
            Registered::New { start, .. } => {
                wmi.devices.push(device);
                Ok(start)
            }
        }
    };
    match outcome {
        Err(_extra) => STATUS_OBJECT_NAME_EXISTS,
        Ok(start) => {
            if start {
                start_worker();
            }
            STATUS_SUCCESS
        }
    }
}

pub(super) fn deregister(device_addr: usize) -> NTSTATUS {
    loop {
        let outcome = {
            let mut wmi = WMI.lock();
            match wmi.registry.deregister(device_addr) {
                Deregistered::Absent => None,
                Deregistered::Removed => {
                    let removed = wmi
                        .devices
                        .iter()
                        .position(|d| d.as_ptr().addr() == device_addr)
                        .map(|i| wmi.devices.swap_remove(i));
                    if wmi.devices.is_empty() {
                        wmi.devices.shrink_to_fit();
                    }
                    Some(Ok(removed))
                }
                Deregistered::Busy => Some(Err(())),
            }
        };
        match outcome {
            None => return STATUS_INVALID_PARAMETER,
            Some(Ok(_removed)) => return STATUS_SUCCESS,
            // A request is with the driver: wait for it to come back,
            // as Windows does, a millisecond at a time.
            Some(Err(())) => {
                // SAFETY: no object is waited on.
                unsafe { wait::wait(None, Some(-10_000)) };
            }
        }
    }
}

/// `WMIGUID_NOTIFICATION`, and the access that asks for a trace
/// provider's block: opens that are for events, not for data.
pub(super) const WMIGUID_NOTIFICATION: u32 = 0x4;
pub(super) const TRACELOG_REGISTER_GUIDS: u32 = 0x0004_0000;

/// Body of a `WMI_GUID_TYPE` object handed out by [`IoWMIOpenBlock`].
#[repr(C)]
pub(crate) struct WmiGuidBlock {
    guid: [u8; 16],
}

impl WmiGuidBlock {
    /// Construct a `WmiGuidBlock` carrying `guid`.
    pub(crate) const fn new(guid: [u8; 16]) -> Self {
        Self { guid }
    }
}

// SAFETY: `WMI_GUID_TYPE` bodies are `WmiGuidBlock` initialized before publication.
unsafe impl object::object::TypedBody for WmiGuidBlock {
    const TYPE: &'static object::object::ObjectType = &object::object::WMI_GUID_TYPE;
}

// SAFETY: `WmiGuidBlock` holds only an immutable `[u8; 16]` written once at creation.
unsafe impl object::object::SafeBody for WmiGuidBlock {}

/// `IRP_MJ_SYSTEM_CONTROL` query minor functions (`wmistr.h`).
pub(super) const IRP_MN_QUERY_ALL_DATA: u8 = 0;
pub(super) const IRP_MN_QUERY_SINGLE_INSTANCE: u8 = 1;
pub(super) const WNODE_FLAG_ALL_DATA: u32 = 0x0000_0001;
pub(super) const WNODE_FLAG_SINGLE_INSTANCE: u32 = 0x0000_0002;
pub(super) const WNODE_FLAG_PDO_INSTANCE_NAMES: u32 = 0x0000_0400;

/// Send one `IRP_MJ_SYSTEM_CONTROL` query (`IRP_MN_QUERY_ALL_DATA` or
/// `IRP_MN_QUERY_SINGLE_INSTANCE`) to `device`, passing `guid` as
/// `Parameters.WMI.DataPath` and `buffer`/`size` as the WNODE buffer.
///
/// # Safety
/// `device` is a live referenced device object; `buffer` is `size` bytes of pool.
pub(super) unsafe fn send_query(
    device: *mut DEVICE_OBJECT,
    minor: u8,
    guid: &[u8; 16],
    buffer: *mut u8,
    size: usize,
) -> Option<(NTSTATUS, usize)> {
    // SAFETY: `guid` is a 16-byte array matching `GUID`'s layout.
    let parsed_guid = unsafe { guid.as_ptr().cast::<GUID>().read_unaligned() };
    let Ok(guid_box) = PoolBox::try_new(TAG, Opaque::new(parsed_guid)) else {
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0));
    };
    let guid_addr = Opaque::as_ptr(&*guid_box).addr();
    // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    let held = device::attached_device_ref(&dev);
    let top_ptr = held.as_ptr();
    // SAFETY: `held` keeps `top_ptr` live.
    let top_dev = unsafe { device::DevPtr::from_raw(top_ptr) };
    let Some(req) = irp::FreshIrp::try_new(top_dev.stack_size().saturating_add(1)) else {
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0));
    };
    let view = req.as_view();
    let _ = view
        .step_to_next_location()
        .expect("WMI query IRP has WMI's own stack location");
    // SAFETY: `buffer` is `size` bytes of pool valid until completion.
    unsafe { view.set_system_buffer(buffer.cast()) };
    view.bind_current_thread();
    view.set_status(STATUS_NOT_SUPPORTED);
    let location = view
        .next_location()
        .expect("WMI query IRP has a lower stack location");
    location.set_major_function(IRP_MJ_SYSTEM_CONTROL);
    location.set_minor_function(minor);
    location.set_parameters([
        device.addr() as u64,
        guid_addr as u64,
        size as u64,
        buffer.addr() as u64,
    ]);
    let guid_raw = guid_box.into_raw();
    // SAFETY: `top_dev` is kept alive by `held` in `SyncWait`; `guid_raw` stays
    // in pool until `wait_outcome` returns (or remains leaked on SEH unwind).
    let wait = match unsafe { req.send_sync_completion(&top_dev, Some(held)) } {
        Ok(w) => w,
        Err(st) => {
            // SAFETY: request was not sent; reclaim `guid_raw`.
            drop(unsafe { PoolBox::from_raw(guid_raw) });
            return Some((st, 0));
        }
    };
    let outcome = wait.wait_outcome();
    // SAFETY: completion has finished; reclaim `guid_raw`.
    drop(unsafe { PoolBox::from_raw(guid_raw) });
    Some((outcome.iosb_status, outcome.information))
}

/// Reclaims a WMI query pool buffer after [`send_query`] completes normally.
///
/// While [`send_query`] is in flight (or if it returns `None` / unwinds via SEH),
/// ownership is lowered to a raw pointer via `PoolBlock::into_raw()` so no
/// uncovered destructor crosses the driver call and a tardy driver holding
/// `IRP.SystemBuffer` never hits a UAF.
pub(super) struct CompletedWmiBuf(pub(super) *mut u8);

impl Drop for CompletedWmiBuf {
    fn drop(&mut self) {
        // SAFETY: `send_query` returned `Some(_)`, meaning the IRP completed
        // and no driver references this uniquely owned pool block anymore.
        drop(unsafe { pool::PoolBlock::adopt(self.0) });
    }
}

/// Snapshot and reference all active provider devices registered for `guid`.
pub(super) fn referenced_providers(guid: &[u8; 16]) -> Vec<(ObRef<DEVICE_OBJECT>, u32)> {
    let mut out = Vec::new();
    let guard = WMI.lock();
    for (dev_addr, prov_id) in guard.registry.providers_for(guid) {
        if let Some(held) = guard
            .devices
            .iter()
            .find(|d| d.as_ptr().addr() == dev_addr)
            .cloned()
        {
            out.push((held, prov_id));
        }
    }
    out
}

/// Read the `GUID` stored in a `WMI_GUID_TYPE` object, returning `None` if
/// `data_block_object` is null or not a `WMI_GUID_TYPE` object.
///
/// # Safety
/// `data_block_object` must be null or point to a live OB object body.
pub(super) unsafe fn block_guid(data_block_object: *mut WmiGuidBlock) -> Option<[u8; 16]> {
    if data_block_object.is_null() {
        return None;
    }
    // SAFETY: per the contract.
    let ty = unsafe { object::object::type_of(data_block_object.cast()) };
    if !core::ptr::eq(ty, &raw const object::object::WMI_GUID_TYPE) {
        return None;
    }
    // SAFETY: `data_block_object` is a live `WmiGuidBlock`.
    Some(unsafe { (*data_block_object).guid })
}
