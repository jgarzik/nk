//! WMI, with no consumer: devices register as data providers, are asked
//! for their registration as Windows asks, and after that nothing ever
//! asks them anything. Events they fire are taken and dropped.
//!
//! The bookkeeping is `nk_tracing::wmi::Registry`, under one lock. The
//! registration request is sent from a system worker thread through the
//! ordinary IRP path. What is and is not done is in
//! `doc/design/tracing.md`.

#![allow(non_snake_case)]

use super::{device, irp};
use crate::executive::work;
use crate::kcore::{Rank, SpinLock, wait};
use crate::memory::pool::{self, PoolBox};
use crate::object::object::{ObRef, Opaque};
use crate::{debug, object};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::etw::*;
use nk_ntabi::ex::{DELAYED_WORK_QUEUE, WORK_QUEUE_ITEM};
use nk_ntabi::io::*;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::status::*;
use nk_tracing::wmi::{self as rules, Deregistered, Registered, Registry};

/// Registered WMI devices and their owned OB references, kept under [`WMI`].
struct WmiState {
    registry: Registry,
    devices: Vec<ObRef<DEVICE_OBJECT>>,
}

/// The devices registered, and the requests owed them.
static WMI: SpinLock<WmiState> = SpinLock::new(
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
fn start_worker() {
    // SAFETY: the item is on no queue: the registry starts a worker only
    // when none is at work or queued.
    unsafe { work::queue_raw(WORKER.as_ptr(), DELAYED_WORK_QUEUE) };
}

/// Pool tag of the buffer a driver writes its registration into.
const TAG: u32 = u32::from_le_bytes(*b"WmiD");
/// The size of the first buffer offered, as on Windows.
const FIRST_BUFFER: usize = 0x2000;
/// What a driver reports as written when all it wrote is the size it
/// needs.
const NEEDED_ONLY: usize = size_of::<u32>();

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
        ask(&dev, update);
        WMI.lock().registry.work_done(dev.as_ptr().addr());
    }
}

/// Ask `device` for its registration, as Windows does: the newer
/// request first, the older if the driver fails that; a larger buffer
/// when the driver says how large. The answer is checked and let go:
/// with no consumer, nothing would ever read it.
///
/// One rule is NK's own: a driver that asks for a buffer no larger than
/// the one it was given is not asked again. Windows goes on for ever.
fn ask(device: &ObRef<DEVICE_OBJECT>, update: bool) {
    let mut size = FIRST_BUFFER;
    loop {
        // Not zeroed, as on Windows.
        let buffer = pool::alloc(size, TAG);
        if buffer.is_null() {
            return;
        }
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
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(buffer) }.ok();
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
            && let Some(pdos) = rules::registration_pdos(&reply, minor == IRP_MN_REGINFO_EX)
        {
            // The driver referenced each physical device object for
            // WMI, which keeps only the names of the data blocks: the
            // references go back.
            for pdo in pdos {
                // SAFETY: an object the driver referenced on WMI's
                // behalf.
                unsafe { object::object::dereference(pdo as *mut u8) };
            }
            if let Some(guids) = rules::registration_guids(&reply) {
                WMI.lock().registry.set_guids(device.as_ptr().addr(), guids);
            }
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
unsafe fn send(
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
const REGISTER: u32 = 1;
const DEREGISTER: u32 = 2;
const REREGISTER: u32 = 3;
const UPDATE_GUIDS: u32 = 4;
const BLOCK_IRPS: u32 = 5;
/// `WMIREG_FLAG_TRACE_PROVIDER` and the trace-notification bits that go
/// with it: the bits the pinned kernel takes off an action.
const TRACE_BITS: u32 = 0x00F1_0000;
const FLAG_CALLBACK: u32 = 0x8000_0000;

fn register(device: ObRef<DEVICE_OBJECT>) -> NTSTATUS {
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

fn deregister(device_addr: usize) -> NTSTATUS {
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

/// [`IoWMIRegistrationControl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiregistrationcontrol).
///
/// Registering returns at once; a worker thread then sends the device
/// `IRP_MN_REGINFO_EX`, and `IRP_MN_REGINFO` if the driver fails that.
/// Deregistering waits for a request that is with the driver. Statuses
/// are Windows': a device registered already
/// (`STATUS_OBJECT_NAME_EXISTS`, a success), one not registered and an
/// unknown action (`STATUS_INVALID_PARAMETER`).
///
/// An action that carries `WMIREG_FLAG_TRACE_PROVIDER`, and with it the
/// bits that ask for trace notifications (what `partmgr.sys` and
/// `volmgr.sys` pass), is taken without those bits, as the pinned kernel
/// takes it while WMI runs: the device is registered as any other. No
/// trace session exists to enable it, so the notifications are never
/// due.
///
/// Partial: a registration by callback (`WMIREG_FLAG_CALLBACK`, which
/// names a routine where the device would be) is the way WPP registered
/// before `EtwRegisterClassicProvider` existed. NK does not take it and
/// answers `STATUS_UNSUCCESSFUL`, as Windows does while WMI is not
/// running.
///
/// # Safety
/// `device` is a live device object, unless the action is by callback.
/// Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoWMIRegistrationControl(
    device: *mut DEVICE_OBJECT,
    action: u32,
) -> NTSTATUS {
    if action & FLAG_CALLBACK != 0 {
        return STATUS_UNSUCCESSFUL;
    }
    let action = action & !TRACE_BITS;
    // SAFETY: per the contract.
    unsafe { device::check(device, "IoWMIRegistrationControl") };
    match action {
        REGISTER => {
            // SAFETY: per the contract, `device` is a live `DEVICE_OBJECT`.
            let held = unsafe { ObRef::new_typed(device) };
            register(held)
        }
        DEREGISTER => deregister(device.addr()),
        REREGISTER => match deregister(device.addr()) {
            status if nt_success(status) => {
                // SAFETY: per the contract, `device` is a live `DEVICE_OBJECT`.
                let held = unsafe { ObRef::new_typed(device) };
                register(held)
            }
            status => status,
        },
        UPDATE_GUIDS => {
            let start = WMI.lock().registry.update(device.addr());
            match start {
                None => STATUS_INVALID_PARAMETER,
                Some(start) => {
                    if start {
                        start_worker();
                    }
                    STATUS_SUCCESS
                }
            }
        }
        BLOCK_IRPS => {
            if WMI.lock().registry.block(device.addr()) {
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_PARAMETER
            }
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// `WMIGUID_NOTIFICATION`, and the access that asks for a trace
/// provider's block: opens that are for events, not for data.
const WMIGUID_NOTIFICATION: u32 = 0x4;
const TRACELOG_REGISTER_GUIDS: u32 = 0x0004_0000;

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

/// [`IoWMIOpenBlock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiopenblock):
/// open a WMI data block, by its GUID, to query it, set it or run its
/// methods. A block no registered device's registration names is not
/// there: `STATUS_WMI_GUID_NOT_FOUND`, as the pinned kernel answers
/// such an open (`WmipOpenBlock`), and nothing is written.
///
/// For a block registered by a live driver (e.g. `kbdclass.sys`
/// `MSKeyboard_ExtendedID` queried by `win32kbase.sys` when attaching a USB
/// HID keyboard), returns a referenced `WMI_GUID_TYPE` object so the caller
/// can proceed through `IoWMIHandleToInstanceName` / `ObDereferenceObject`.
///
/// # Safety
/// `guid` is readable; `data_block_object` is writable.
pub(crate) unsafe extern "C" fn IoWMIOpenBlock(
    guid: *const GUID,
    desired_access: u32,
    data_block_object: *mut *mut WmiGuidBlock,
) -> NTSTATUS {
    if guid.is_null() || data_block_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract: a GUID is sixteen bytes.
    let name = unsafe { guid.cast::<[u8; 16]>().read_unaligned() };
    if desired_access & TRACELOG_REGISTER_GUIDS != 0 {
        debug::bugcheck(format_args!(
            "IoWMIOpenBlock: opening the WMI block {name:02x?} for tracelog registration \
             (access {desired_access:#x}) is not implemented"
        ));
    }
    // `WMIGUID_NOTIFICATION` opens succeed even before a provider registers the
    // GUID so consumers (e.g., `mrxsmb.sys`) can attach a callback via
    // `IoWMISetNotificationCallback`.
    if desired_access & WMIGUID_NOTIFICATION == 0 && !WMI.lock().registry.registers(&name) {
        return STATUS_WMI_GUID_NOT_FOUND;
    }
    let Some(obj) =
        object::object::create_in_place(object::object::InitValue(WmiGuidBlock::new(name)))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: per the contract; transfers the initial creation reference to the caller.
    unsafe { data_block_object.write(obj.into_typed_raw()) };
    STATUS_SUCCESS
}

/// [`IoWMIDeviceObjectToProviderId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmideviceobjecttoproviderid):
/// the provider id a registered device has; zero for one that is not
/// registered. Callable at `DISPATCH_LEVEL`.
pub(crate) extern "C" fn IoWMIDeviceObjectToProviderId(device: *mut DEVICE_OBJECT) -> u32 {
    WMI.lock().registry.provider_id(device.addr())
}

/// `IRP_MJ_SYSTEM_CONTROL` query minor functions (`wmistr.h`).
const IRP_MN_QUERY_ALL_DATA: u8 = 0;
const IRP_MN_QUERY_SINGLE_INSTANCE: u8 = 1;
const WNODE_FLAG_ALL_DATA: u32 = 0x0000_0001;
const WNODE_FLAG_SINGLE_INSTANCE: u32 = 0x0000_0002;
const WNODE_FLAG_PDO_INSTANCE_NAMES: u32 = 0x0000_0400;

/// Send one `IRP_MJ_SYSTEM_CONTROL` query (`IRP_MN_QUERY_ALL_DATA` or
/// `IRP_MN_QUERY_SINGLE_INSTANCE`) to `device`, passing `guid` as
/// `Parameters.WMI.DataPath` and `buffer`/`size` as the WNODE buffer.
///
/// # Safety
/// `device` is a live referenced device object; `buffer` is `size` bytes of pool.
unsafe fn send_query(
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

/// Snapshot and reference all active provider devices registered for `guid`.
fn referenced_providers(guid: &[u8; 16]) -> Vec<(ObRef<DEVICE_OBJECT>, u32)> {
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
unsafe fn block_guid(data_block_object: *mut WmiGuidBlock) -> Option<[u8; 16]> {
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

/// [`IoWMIHandleToInstanceName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmihandletoinstancename):
/// resolve a device `FILE_OBJECT` handle to its PnP WMI instance name
/// (`<DeviceInstanceId>_0`), verifying a device in the handle's stack
/// registered `data_block_object`'s GUID.
///
/// # Safety
/// `data_block_object` is a `WMI_GUID_TYPE` object; `instance_name` is writable.
pub(crate) unsafe extern "C" fn IoWMIHandleToInstanceName(
    data_block_object: *mut WmiGuidBlock,
    device_handle: *mut c_void,
    instance_name: *mut nk_ntabi::io::UNICODE_STRING,
) -> NTSTATUS {
    if instance_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `data_block_object` is a `WMI_GUID_TYPE` object.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `IoWMIHandleToInstanceName` is a kernel DDI.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let file_ref = match object::handle::lookup::<FILE_OBJECT, object::handle::NoAccess>(
        nk_ntabi::ob::Handle::from_u64(device_handle as u64),
        &rq,
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `file_ref` holds a live `FILE_OBJECT`.
    let dev = unsafe { (*file_ref.as_ptr()).DeviceObject };
    if dev.is_null() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    // Find the stack's base PDO and verify at least one device in the stack
    // registered `guid`.
    // SAFETY: `dev` is live while `file_ref` is held.
    let dev_ptr = unsafe { device::DevPtr::from_raw(dev) };
    let pdo_ref = device::attachment_base_ref(&dev_ptr);
    let pdo = pdo_ref.as_ptr();
    let providers = referenced_providers(&guid);
    let mut stack_matches = false;
    for (prov_ref, _) in &providers {
        let prov_dev = device::DevPtr::from_ref(prov_ref);
        let prov_pdo = device::attachment_base_ref(&prov_dev);
        if prov_pdo.as_ptr() == pdo {
            stack_matches = true;
            break;
        }
    }
    let node_opt = if stack_matches {
        crate::pnp::node::get(pdo.addr())
    } else {
        None
    };
    drop(pdo_ref);
    let Some(node) = node_opt else {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    };
    let mut units: Vec<u16> = node.instance.encode_utf16().collect();
    units.push(u16::from(b'_'));
    units.push(u16::from(b'0'));
    let byte_len = units.len() * 2;
    let max_len = byte_len + 2;
    let (Ok(len_u16), Ok(max_u16)) = (u16::try_from(byte_len), u16::try_from(max_len)) else {
        return STATUS_NAME_TOO_LONG;
    };
    let buf = pool::alloc(max_len, TAG).cast::<u16>();
    if buf.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `buf` holds `max_len` bytes (`units.len() + 1` u16s) and does not overlap `units`.
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len()) };
    let term = buf.wrapping_add(units.len());
    // SAFETY: `term` points to the trailing NUL slot within `buf`.
    unsafe { term.write(0) };
    let out_us = nk_ntabi::io::UNICODE_STRING {
        Length: len_u16,
        MaximumLength: max_u16,
        Buffer: buf,
    };
    // SAFETY: caller guarantees non-null `instance_name` is writable.
    unsafe { instance_name.write_unaligned(out_us) };
    STATUS_SUCCESS
}

/// [`IoWMIQuerySingleInstance`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiquerysingleinstance):
/// send `IRP_MN_QUERY_SINGLE_INSTANCE` to the registered provider(s) for
/// `data_block_object`'s GUID and copy the resulting `WNODE_SINGLE_INSTANCE`
/// into `out_buffer`.
///
/// # Safety
/// Pointer arguments must satisfy the WDM `IoWMIQuerySingleInstance` contract.
pub(crate) unsafe extern "C" fn IoWMIQuerySingleInstance(
    data_block_object: *mut WmiGuidBlock,
    instance_name: *const nk_ntabi::io::UNICODE_STRING,
    in_out_buffer_size: *mut u32,
    out_buffer: *mut c_void,
) -> NTSTATUS {
    if instance_name.is_null() || in_out_buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees non-null `instance_name` is readable.
    let name_us = unsafe { instance_name.read_unaligned() };
    // SAFETY: caller guarantees non-null `in_out_buffer_size` is readable.
    let caller_size = unsafe { in_out_buffer_size.read_unaligned() } as usize;
    if name_us.Length == 0 || name_us.Buffer.is_null() || (name_us.Length & 1) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name_bytes = usize::from(name_us.Length);
    // `WNODE_SINGLE_INSTANCE`: 0x40-byte header + 2-byte length + UTF-16 name, aligned to 8.
    const OFFSET_INSTANCE_NAME: usize = 0x40;
    const OFFSET_INSTANCE_NAME_U32: u32 = 0x40;
    let data_block_offset = (OFFSET_INSTANCE_NAME + 2 + name_bytes).next_multiple_of(8);
    let buf_size = caller_size.max(data_block_offset + 64);
    let (Ok(data_off_u32), Ok(buf_size_u32)) =
        (u32::try_from(data_block_offset), u32::try_from(buf_size))
    else {
        return STATUS_INVALID_PARAMETER;
    };

    let providers = referenced_providers(&guid);
    if providers.is_empty() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    for (prov_ref, prov_id) in providers {
        let buf = pool::alloc_zeroed(buf_size, TAG);
        if buf.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let hdr = buf.cast::<WNODE_HEADER>();
        // SAFETY: `guid` is a 16-byte `[u8; 16]` array matching `GUID`'s size.
        let guid_val = unsafe { guid.as_ptr().cast::<GUID>().read_unaligned() };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).BufferSize = buf_size_u32 };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).ProviderId = prov_id };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).Guid = guid_val };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).Flags = WNODE_FLAG_SINGLE_INSTANCE };
        let off_name_slot = buf.wrapping_add(0x30).cast::<u32>();
        // SAFETY: `0x30 + 4 <= buf_size`.
        unsafe { off_name_slot.write_unaligned(OFFSET_INSTANCE_NAME_U32) };
        let inst_idx_slot = buf.wrapping_add(0x34).cast::<u32>();
        // SAFETY: `0x34 + 4 <= buf_size`.
        unsafe { inst_idx_slot.write_unaligned(0) }; // InstanceIndex
        let data_off_slot = buf.wrapping_add(0x38).cast::<u32>();
        // SAFETY: `0x38 + 4 <= buf_size`.
        unsafe { data_off_slot.write_unaligned(data_off_u32) };
        let size_data_slot = buf.wrapping_add(0x3C).cast::<u32>();
        // SAFETY: `0x3C + 4 <= buf_size`.
        unsafe { size_data_slot.write_unaligned(0) }; // SizeDataBlock
        let name_len_slot = buf.wrapping_add(OFFSET_INSTANCE_NAME).cast::<u16>();
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 <= buf_size`.
        unsafe { name_len_slot.write_unaligned(name_us.Length) };
        let name_dst = buf.wrapping_add(OFFSET_INSTANCE_NAME + 2);
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 + name_bytes <= buf_size` and `name_us.Buffer` is readable for `name_bytes`.
        unsafe {
            core::ptr::copy_nonoverlapping(name_us.Buffer.cast::<u8>(), name_dst, name_bytes)
        };
        let dev = prov_ref.as_ptr();
        // SAFETY: `dev` is held by `prov_ref`; `buf` is `buf_size` bytes of pool.
        let answered =
            unsafe { send_query(dev, IRP_MN_QUERY_SINGLE_INSTANCE, &guid, buf, buf_size) };
        let Some((status, written)) = answered else {
            // `send_query` intentionally leaked the uncompleted IRP whose
            // `SystemBuffer` points at `buf`; do not free `buf` here or a
            // tardy driver touching `SystemBuffer` would hit a UAF.
            return STATUS_UNSUCCESSFUL;
        };
        if status == STATUS_WMI_INSTANCE_NOT_FOUND || status == STATUS_WMI_GUID_NOT_FOUND {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            continue;
        }
        if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
            // SAFETY: `buf` holds at least 4 bytes.
            let needed = unsafe { buf.cast::<u32>().read_unaligned() };
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            // SAFETY: per the contract.
            unsafe { in_out_buffer_size.write_unaligned(needed) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        if nt_success(status) {
            let total = written.min(buf_size);
            let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
            if total > caller_size || out_buffer.is_null() {
                // SAFETY: pool block is uniquely owned and no longer referenced.
                unsafe { pool::free(buf) }.ok();
                // SAFETY: per the contract.
                unsafe { in_out_buffer_size.write_unaligned(total_u32) };
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: `out_buffer` is writable for `caller_size >= total` bytes and does not overlap `buf`.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.cast_const(), out_buffer.cast::<u8>(), total);
            }
            // SAFETY: caller guarantees non-null `in_out_buffer_size` is writable.
            unsafe { in_out_buffer_size.write_unaligned(total_u32) };
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            return STATUS_SUCCESS;
        }
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(buf) }.ok();
        return status;
    }
    STATUS_WMI_INSTANCE_NOT_FOUND
}

/// [`IoWMIQueryAllData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiqueryalldata):
/// send `IRP_MN_QUERY_ALL_DATA` to the registered provider(s) for
/// `data_block_object`'s GUID and copy the resulting `WNODE_ALL_DATA` into
/// `out_buffer`.
///
/// # Safety
/// Pointer arguments must satisfy the WDM `IoWMIQueryAllData` contract.
pub(crate) unsafe extern "C" fn IoWMIQueryAllData(
    data_block_object: *mut WmiGuidBlock,
    in_out_buffer_size: *mut u32,
    out_buffer: *mut c_void,
) -> NTSTATUS {
    if in_out_buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: per the contract.
    let caller_size = unsafe { in_out_buffer_size.read_unaligned() as usize };
    let providers = referenced_providers(&guid);
    if providers.is_empty() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    // `WNODE_ALL_DATA` fixed header is 0x48 bytes (WNODE_HEADER 0x30 + 6 u32s).
    let buf_size = caller_size.max(0x100);
    let Ok(buf_size_u32) = u32::try_from(buf_size) else {
        return STATUS_INVALID_PARAMETER;
    };
    for (prov_ref, prov_id) in providers {
        let buf = pool::alloc_zeroed(buf_size, TAG);
        if buf.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let hdr = buf.cast::<WNODE_HEADER>();
        // SAFETY: `guid` is a 16-byte `[u8; 16]` array matching `GUID`'s size.
        let guid_val = unsafe { guid.as_ptr().cast::<GUID>().read_unaligned() };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).BufferSize = buf_size_u32 };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).ProviderId = prov_id };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).Guid = guid_val };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).Flags = WNODE_FLAG_ALL_DATA | WNODE_FLAG_PDO_INSTANCE_NAMES };
        let data_off_slot = buf.wrapping_add(0x30).cast::<u32>();
        // SAFETY: `0x30 + 4 <= buf_size`.
        unsafe { data_off_slot.write_unaligned(0x48) }; // DataBlockOffset
        let dev = prov_ref.as_ptr();
        // SAFETY: `dev` is held by `prov_ref`; `buf` is `buf_size` bytes of pool.
        let answered = unsafe { send_query(dev, IRP_MN_QUERY_ALL_DATA, &guid, buf, buf_size) };
        let Some((status, written)) = answered else {
            // `send_query` intentionally leaked the uncompleted IRP whose
            // `SystemBuffer` points at `buf`; do not free `buf` here or a
            // tardy driver touching `SystemBuffer` would hit a UAF.
            return STATUS_UNSUCCESSFUL;
        };
        if status == STATUS_WMI_GUID_NOT_FOUND || status == STATUS_WMI_INSTANCE_NOT_FOUND {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            continue;
        }
        if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
            // SAFETY: `buf` holds at least 4 bytes.
            let needed = unsafe { buf.cast::<u32>().read_unaligned() };
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            // SAFETY: per the contract.
            unsafe { in_out_buffer_size.write_unaligned(needed) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        if nt_success(status) {
            let total = written.min(buf_size);
            let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
            if total > caller_size || out_buffer.is_null() {
                // SAFETY: pool block is uniquely owned and no longer referenced.
                unsafe { pool::free(buf) }.ok();
                // SAFETY: per the contract.
                unsafe { in_out_buffer_size.write_unaligned(total_u32) };
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: `out_buffer` is writable for `caller_size >= total` bytes and does not overlap `buf`.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.cast_const(), out_buffer.cast::<u8>(), total);
            }
            // SAFETY: caller guarantees non-null `in_out_buffer_size` is writable.
            unsafe { in_out_buffer_size.write_unaligned(total_u32) };
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            return STATUS_SUCCESS;
        }
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(buf) }.ok();
        return status;
    }
    STATUS_WMI_INSTANCE_NOT_FOUND
}

/// [`IoWMIWriteEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiwriteevent):
/// fire a WMI event. Nobody has asked for any, so the event is dropped:
/// the block, which is the kernel's from the moment it says yes, is
/// freed. Windows frees it from a worker thread a moment later; no
/// driver can tell.
///
/// An event marked as a trace event (`WNODE_FLAG_TRACED_GUID`) goes to
/// the trace session its header names, and stays the caller's: there
/// is no session (`STATUS_INVALID_HANDLE`), after Windows' two checks
/// of its size.
///
/// # Safety
/// `event` is a pool block that begins with a `WNODE_HEADER`. Called at
/// `DISPATCH_LEVEL` or below.
pub(crate) unsafe extern "C" fn IoWMIWriteEvent(event: *mut c_void) -> NTSTATUS {
    let header = event.cast::<WNODE_HEADER>();
    let size_slot = header
        .wrapping_byte_add(core::mem::offset_of!(WNODE_HEADER, BufferSize))
        .cast::<u32>();
    // SAFETY: caller guarantees `event` begins with a readable `WNODE_HEADER`.
    let size = unsafe { size_slot.read_unaligned() };
    let flags_slot = header
        .wrapping_byte_add(core::mem::offset_of!(WNODE_HEADER, Flags))
        .cast::<u32>();
    // SAFETY: caller guarantees `event` begins with a readable `WNODE_HEADER`.
    let flags = unsafe { flags_slot.read_unaligned() };
    if flags & (WNODE_FLAG_TRACED_GUID | WNODE_FLAG_LOG_WNODE) != 0 {
        if (size as usize) < size_of::<WNODE_HEADER>() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let traced = flags & WNODE_FLAG_TRACED_GUID != 0;
        let limit = if traced { 0xFFFF } else { 0x7FFF_FFFF };
        if size > limit {
            return STATUS_BUFFER_OVERFLOW;
        }
        if traced {
            return STATUS_INVALID_HANDLE;
        }
    }
    // SAFETY: per the contract; anything but a pool block stops the
    // system, as freeing it does on Windows.
    unsafe { pool::free_checked(event) };
    STATUS_SUCCESS
}

/// [`WmiGetClock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wmistr/nf-wmistr-wmigetclock):
/// read the requested WMI/ETW timestamp clock (`WmiSystemTime`,
/// `WmiPerformanceCounter`, or CPU cycle counter).
pub(crate) extern "C" fn WmiGetClock(clock_type: u32, _context: *mut c_void) -> u64 {
    match clock_type {
        // WmiSystemTime / WmiClockSystemTime
        0 | 1 => crate::kcore::time::system_time(),
        // WmiClockPerformanceCounter
        2 => crate::kcore::time::read_performance_counter()
            .0
            .cast_unsigned(),
        // WmiClockCpuCycleCounter
        5 => crate::arch::counter(),
        _ => crate::kcore::time::system_time(),
    }
}

/// [`IoWMIExecuteMethod`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiexecutemethod):
/// invoke WMI method `method_id` on `instance_name` via `IRP_MN_EXECUTE_METHOD`
/// (`0x09`) against registered providers for `data_block_object`'s GUID
/// (`acpi.sys`).
///
/// # Safety
/// Pointer arguments must satisfy the WDM `IoWMIExecuteMethod` contract.
pub(crate) unsafe extern "C" fn IoWMIExecuteMethod(
    data_block_object: *mut WmiGuidBlock,
    instance_name: *const nk_ntabi::io::UNICODE_STRING,
    method_id: u32,
    in_buffer_size: u32,
    out_buffer_size: *mut u32,
    in_out_buffer: *mut u8,
) -> NTSTATUS {
    const IRP_MN_EXECUTE_METHOD: u8 = 0x09;
    const WNODE_FLAG_METHOD_ITEM: u32 = 0x0000_0008;

    if instance_name.is_null() || out_buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if in_buffer_size > 0 && in_out_buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees non-null `instance_name` is readable.
    let name_us = unsafe { instance_name.read_unaligned() };
    // SAFETY: caller guarantees non-null `out_buffer_size` is readable.
    let caller_out_size = unsafe { out_buffer_size.read_unaligned() } as usize;
    if name_us.Length == 0 || name_us.Buffer.is_null() || (name_us.Length & 1) != 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let name_bytes = usize::from(name_us.Length);
    // `WNODE_METHOD_ITEM`: 0x44-byte header + 2-byte length + UTF-16 name, aligned to 8.
    const OFFSET_INSTANCE_NAME: usize = 0x44;
    const OFFSET_INSTANCE_NAME_U32: u32 = 0x44;
    let data_block_offset = (OFFSET_INSTANCE_NAME + 2 + name_bytes).next_multiple_of(8);
    let in_len = in_buffer_size as usize;
    let payload_room = in_len.max(caller_out_size).max(64);
    let buf_size = data_block_offset + payload_room;
    let (Ok(data_off_u32), Ok(buf_size_u32)) =
        (u32::try_from(data_block_offset), u32::try_from(buf_size))
    else {
        return STATUS_INVALID_PARAMETER;
    };

    let providers = referenced_providers(&guid);
    if providers.is_empty() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    for (prov_ref, prov_id) in providers {
        let buf = pool::alloc_zeroed(buf_size, TAG);
        if buf.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let hdr = buf.cast::<WNODE_HEADER>();
        // SAFETY: `guid` is a 16-byte `[u8; 16]` array matching `GUID`'s size.
        let guid_val = unsafe { guid.as_ptr().cast::<GUID>().read_unaligned() };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).BufferSize = buf_size_u32 };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).ProviderId = prov_id };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).Guid = guid_val };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).Flags = WNODE_FLAG_METHOD_ITEM };
        let off_name_slot = buf.wrapping_add(0x30).cast::<u32>();
        // SAFETY: `0x30 + 4 <= buf_size`.
        unsafe { off_name_slot.write_unaligned(OFFSET_INSTANCE_NAME_U32) };
        let inst_idx_slot = buf.wrapping_add(0x34).cast::<u32>();
        // SAFETY: `0x34 + 4 <= buf_size`.
        unsafe { inst_idx_slot.write_unaligned(0) }; // InstanceIndex
        let method_id_slot = buf.wrapping_add(0x38).cast::<u32>();
        // SAFETY: `0x38 + 4 <= buf_size`.
        unsafe { method_id_slot.write_unaligned(method_id) };
        let data_off_slot = buf.wrapping_add(0x3C).cast::<u32>();
        // SAFETY: `0x3C + 4 <= buf_size`.
        unsafe { data_off_slot.write_unaligned(data_off_u32) };
        let in_sz_slot = buf.wrapping_add(0x40).cast::<u32>();
        // SAFETY: `0x40 + 4 <= buf_size`.
        unsafe { in_sz_slot.write_unaligned(in_buffer_size) };
        let name_len_slot = buf.wrapping_add(OFFSET_INSTANCE_NAME).cast::<u16>();
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 <= buf_size`.
        unsafe { name_len_slot.write_unaligned(name_us.Length) };
        let name_dst = buf.wrapping_add(OFFSET_INSTANCE_NAME + 2);
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 + name_bytes <= buf_size` and `name_us.Buffer` is readable for `name_bytes`.
        unsafe {
            core::ptr::copy_nonoverlapping(name_us.Buffer.cast::<u8>(), name_dst, name_bytes)
        };
        if in_len > 0 {
            let payload_dst = buf.wrapping_add(data_block_offset);
            // SAFETY: `data_block_offset + in_len <= buf_size` and caller guarantees `in_out_buffer` is readable for `in_len`.
            unsafe {
                core::ptr::copy_nonoverlapping(in_out_buffer.cast_const(), payload_dst, in_len);
            }
        }
        let dev = prov_ref.as_ptr();
        // SAFETY: `dev` is held by `prov_ref`; `buf` is `buf_size` bytes of pool.
        let answered = unsafe { send_query(dev, IRP_MN_EXECUTE_METHOD, &guid, buf, buf_size) };
        let Some((status, written)) = answered else {
            // `send_query` intentionally leaked the uncompleted IRP whose
            // `SystemBuffer` points at `buf`; do not free `buf` here or a
            // tardy driver touching `SystemBuffer` would hit a UAF.
            return STATUS_UNSUCCESSFUL;
        };
        if status == STATUS_WMI_INSTANCE_NOT_FOUND || status == STATUS_WMI_GUID_NOT_FOUND {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            continue;
        }
        if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
            // SAFETY: `buf` holds at least 4 bytes.
            let needed = unsafe { buf.cast::<u32>().read_unaligned() };
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            let out_need = needed.saturating_sub(data_off_u32);
            // SAFETY: per the contract.
            unsafe { out_buffer_size.write_unaligned(out_need) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        if nt_success(status) {
            let out_off_slot = buf.wrapping_add(0x3C).cast::<u32>();
            // SAFETY: `buf` holds the returned `WNODE_METHOD_ITEM` (`0x3C + 4 <= buf_size`).
            let out_off = unsafe { out_off_slot.read_unaligned() } as usize;
            let out_len_slot = buf.wrapping_add(0x40).cast::<u32>();
            // SAFETY: `buf` holds the returned `WNODE_METHOD_ITEM` (`0x40 + 4 <= buf_size`).
            let out_len_u32 = unsafe { out_len_slot.read_unaligned() };
            let out_len = out_len_u32 as usize;
            if out_len > caller_out_size || (out_len > 0 && in_out_buffer.is_null()) {
                // SAFETY: pool block is uniquely owned and no longer referenced.
                unsafe { pool::free(buf) }.ok();
                // SAFETY: per the contract.
                unsafe { out_buffer_size.write_unaligned(out_len_u32) };
                return STATUS_BUFFER_TOO_SMALL;
            }
            if out_len > 0 {
                if out_off.saturating_add(out_len) > buf_size {
                    // SAFETY: pool block is uniquely owned and no longer referenced.
                    unsafe { pool::free(buf) }.ok();
                    return STATUS_UNSUCCESSFUL;
                }
                let src = buf.wrapping_add(out_off);
                // SAFETY: `in_out_buffer` has `caller_out_size >= out_len` bytes,
                // and `out_off + out_len <= buf_size`.
                unsafe { core::ptr::copy_nonoverlapping(src, in_out_buffer, out_len) };
            }
            // SAFETY: per the contract.
            unsafe { out_buffer_size.write_unaligned(out_len_u32) };
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(buf) }.ok();
            return STATUS_SUCCESS;
        }
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(buf) }.ok();
        return status;
    }
    STATUS_WMI_INSTANCE_NOT_FOUND
}

/// [`IoWMISetNotificationCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisetnotificationcallback):
/// register a WMI event notification callback on an open WMI data block
/// (`mrxsmb.sys`).
///
/// # Safety
/// `object` must be null or a valid WMI block object returned by `IoWMIOpenBlock`.
pub(crate) unsafe extern "C" fn IoWMISetNotificationCallback(
    object: *mut WmiGuidBlock,
    _callback: *mut c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    if unsafe { block_guid(object) }.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
