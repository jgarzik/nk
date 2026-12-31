//! WMI device registration, GUID tracking, and IRP_MJ_SYSTEM_CONTROL query
//! delivery (`IoWMIRegistrationControl`, `IoWMI*`, `IoWMIWriteEvent`).
//!
//! The bookkeeping is `crate::lib::tracing::wmi::Registry`, under one lock. The
//! registration request is sent from a system worker thread through the
//! ordinary IRP path. What is and is not done is in
//! `doc/design/tracing.md`.

#![allow(non_snake_case)]

use super::{device, irp};
pub(super) use crate::executive::work;
pub(super) use crate::kcore::{Rank, SpinLock, wait};
use crate::lib::tracing::wmi::{self as rules, Deregistered, Registered, Registry};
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

/// Registered WMI devices and their owned OB references, kept under [`WMI`].
pub(super) struct WmiState {
    pub(super) registry: Registry,
    devices: Vec<ObRef<DEVICE_OBJECT>>,
}

/// Pending user-mode `IOCTL_WMI_RECEIVE_NOTIFICATIONS` waiters and buffered
/// WMI events per open `WmiGuid` event block.
pub(crate) static WMI_NOTIF: SpinLock<rules::NotificationHub> =
    SpinLock::new(Rank::TableLeaf, rules::NotificationHub::new());

/// Asynchronous `PASSIVE_LEVEL` WMI event work items (provider enable/disable
/// control IRPs and `WNODE_EVENT_REFERENCE` single-instance resolution).
enum EventWork {
    Control {
        dev_addr: usize,
        guid: [u8; 16],
        enable: bool,
    },
    ResolveRef(rules::EventReference),
}

struct WmiEventWorkQueue {
    items: Vec<EventWork>,
    working: bool,
}

static WMI_EVENT_QUEUE: SpinLock<WmiEventWorkQueue> = SpinLock::new(
    Rank::TableLeaf,
    WmiEventWorkQueue {
        items: Vec::new(),
        working: false,
    },
);

static EVENT_WORKER: Opaque<WORK_QUEUE_ITEM> = Opaque::new(WORK_QUEUE_ITEM {
    List: LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    },
    WorkerRoutine: crate::kcore::seh::DriverFn::some(run_event_work),
    Parameter: core::ptr::null_mut(),
});

/// Queue `item` for `PASSIVE_LEVEL` execution on [`EVENT_WORKER`].
fn enqueue_event_work(item: EventWork) -> bool {
    let start = {
        let mut q = WMI_EVENT_QUEUE.lock();
        if q.items.try_reserve(1).is_err() {
            return false;
        }
        q.items.push(item);
        !core::mem::replace(&mut q.working, true)
    };
    if start {
        // SAFETY: `working` flipped `false -> true`, so `EVENT_WORKER` is not queued.
        unsafe { work::queue_raw(EVENT_WORKER.as_ptr(), DELAYED_WORK_QUEUE) };
    }
    true
}

/// Queue `IRP_MN_ENABLE_EVENTS` (`enable = true`) or `IRP_MN_DISABLE_EVENTS`
/// (`enable = false`) to every currently registered provider of `guid`.
fn notify_providers_event_state(guid: [u8; 16], enable: bool) {
    let providers: Vec<usize> = WMI
        .lock()
        .registry
        .providers_for(&guid)
        .into_iter()
        .map(|(dev_addr, _)| dev_addr)
        .collect();
    for dev_addr in providers {
        let _ = enqueue_event_work(EventWork::Control {
            dev_addr,
            guid,
            enable,
        });
    }
}

/// Queue a parsed `WNODE_EVENT_REFERENCE` for `PASSIVE_LEVEL`
/// `IRP_MN_QUERY_SINGLE_INSTANCE` resolution and fan-out delivery.
pub(super) fn enqueue_event_reference(ev_ref: rules::EventReference) -> bool {
    enqueue_event_work(EventWork::ResolveRef(ev_ref))
}

/// Worker routine draining [`WMI_EVENT_QUEUE`] at `PASSIVE_LEVEL`.
///
/// # Safety
/// Called as a work routine.
unsafe extern "C" fn run_event_work(_: *mut c_void) {
    loop {
        let next = {
            let mut q = WMI_EVENT_QUEUE.lock();
            if q.items.is_empty() {
                q.items.shrink_to_fit();
                q.working = false;
                return;
            }
            q.items.remove(0)
        };
        match next {
            EventWork::Control {
                dev_addr,
                guid,
                enable,
            } => {
                let dev = {
                    let guard = WMI.lock();
                    guard
                        .devices
                        .iter()
                        .find(|d| d.as_ptr().addr() == dev_addr)
                        .cloned()
                };
                if let Some(dev) = dev {
                    let minor = if enable {
                        IRP_MN_ENABLE_EVENTS
                    } else {
                        IRP_MN_DISABLE_EVENTS
                    };
                    // SAFETY: `dev` owns a live `DEVICE_OBJECT` reference.
                    let _ = unsafe { send_event_control(dev.as_ptr(), minor, &guid) };
                }
            }
            EventWork::ResolveRef(ev_ref) => resolve_event_reference(&ev_ref),
        }
    }
}

/// Send `IRP_MN_ENABLE_EVENTS` (`0x04`) or `IRP_MN_DISABLE_EVENTS` (`0x05`)
/// to `device` for `guid`.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`.
unsafe fn send_event_control(
    device: *mut DEVICE_OBJECT,
    minor: u8,
    guid: &[u8; 16],
) -> Option<(NTSTATUS, usize)> {
    let Ok(guid_box) = PoolBox::try_new(TAG, *guid) else {
        return Some((STATUS_INSUFFICIENT_RESOURCES, 0));
    };
    let guid_addr = PoolBox::as_ptr(&guid_box).addr();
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
        .expect("WMI control IRP has WMI's own stack location");
    view.bind_current_thread();
    view.set_status(STATUS_NOT_SUPPORTED);
    let location = view
        .next_location()
        .expect("WMI control IRP has a lower stack location");
    location.set_major_function(IRP_MJ_SYSTEM_CONTROL);
    location.set_minor_function(minor);
    location.set_parameters([device.addr() as u64, guid_addr as u64, 0, 0]);
    let guid_raw = guid_box.into_raw();
    // SAFETY: `top_dev` is kept alive by `held`; `guid_raw` stays live across wait.
    let wait = match unsafe { req.send_sync_completion(&top_dev, Some(held)) } {
        Ok(w) => w,
        Err(st) => {
            // SAFETY: request was not sent; reclaim `guid_raw`.
            drop(unsafe { PoolBox::from_raw(guid_raw) });
            return Some((st, 0));
        }
    };
    let outcome = wait.wait_outcome();
    // SAFETY: completion finished; reclaim `guid_raw`.
    drop(unsafe { PoolBox::from_raw(guid_raw) });
    Some((outcome.iosb_status, outcome.information))
}

/// Resolve a `WNODE_EVENT_REFERENCE` at `PASSIVE_LEVEL` by querying its target
/// provider via `IRP_MN_QUERY_SINGLE_INSTANCE` and delivering the resulting
/// `WNODE_SINGLE_INSTANCE` through [`deliver_wmi_event`].
fn resolve_event_reference(ev_ref: &rules::EventReference) {
    let providers = referenced_providers(&ev_ref.target_guid);
    if providers.is_empty() {
        return;
    }
    let has_exact_provider =
        ev_ref.provider_id != 0 && providers.iter().any(|(_, pid)| *pid == ev_ref.provider_id);
    for (prov_ref, prov_id) in providers {
        if has_exact_provider && prov_id != ev_ref.provider_id {
            continue;
        }
        let (flags, name_bytes_opt, inst_idx, data_off) = match &ev_ref.target {
            rules::EventReferenceTarget::InstanceIndex(idx) => (
                WNODE_FLAG_SINGLE_INSTANCE | rules::WNODE_FLAG_STATIC_INSTANCE_NAMES,
                None,
                *idx,
                0x40usize,
            ),
            rules::EventReferenceTarget::InstanceName(units) => {
                let name_bytes = units.len().saturating_mul(2);
                let data_off = (0x40usize.saturating_add(2).saturating_add(name_bytes) + 7) & !7;
                (
                    WNODE_FLAG_SINGLE_INSTANCE,
                    Some((units.as_slice(), name_bytes)),
                    0,
                    data_off,
                )
            }
        };
        let Ok(data_off_u32) = u32::try_from(data_off) else {
            continue;
        };
        let mut buf_size = data_off
            .saturating_add(ev_ref.target_data_size as usize)
            .clamp(0x100, rules::MAX_EVENT_PAYLOAD_BYTES);
        for _attempt in 0..2 {
            let Ok(buf_size_u32) = u32::try_from(buf_size) else {
                break;
            };
            let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(buf_size, TAG) else {
                break;
            };
            let buf = block.as_mut_ptr();
            let hdr = buf.cast::<WNODE_HEADER>();
            // SAFETY: `target_guid` is 16 bytes matching `GUID`.
            let guid_val = unsafe { ev_ref.target_guid.as_ptr().cast::<GUID>().read_unaligned() };
            // SAFETY: `buf` holds `buf_size >= 0x100` zeroed bytes.
            unsafe { (*hdr).BufferSize = buf_size_u32 };
            // SAFETY: `buf` holds `buf_size >= 0x100` zeroed bytes.
            unsafe { (*hdr).ProviderId = prov_id };
            // SAFETY: `buf` holds `buf_size >= 0x100` zeroed bytes.
            unsafe { (*hdr).Guid = guid_val };
            // SAFETY: `buf` holds `buf_size >= 0x100` zeroed bytes.
            unsafe { (*hdr).Flags = flags };
            let off_inst_slot = buf.wrapping_add(0x30).cast::<u32>();
            let inst_idx_slot = buf.wrapping_add(0x34).cast::<u32>();
            let data_off_slot = buf.wrapping_add(0x38).cast::<u32>();
            if let Some((units, name_bytes)) = name_bytes_opt {
                let Ok(name_u16) = u16::try_from(name_bytes) else {
                    break;
                };
                if 0x42usize.saturating_add(name_bytes) > buf_size {
                    break;
                }
                // SAFETY: `0x30 + 4 <= buf_size`.
                unsafe { off_inst_slot.write_unaligned(0x40) };
                // SAFETY: `0x38 + 4 <= buf_size`.
                unsafe { data_off_slot.write_unaligned(data_off_u32) };
                // SAFETY: `0x40 + 2 <= buf_size`.
                unsafe {
                    buf.wrapping_add(0x40)
                        .cast::<u16>()
                        .write_unaligned(name_u16)
                };
                for (k, &u) in units.iter().enumerate() {
                    // SAFETY: `0x42 + k*2 + 2 <= buf_size`.
                    unsafe {
                        buf.wrapping_add(0x42 + k * 2)
                            .cast::<u16>()
                            .write_unaligned(u);
                    }
                }
            } else {
                // SAFETY: `0x34 + 4 <= buf_size`.
                unsafe { inst_idx_slot.write_unaligned(inst_idx) };
                // SAFETY: `0x38 + 4 <= buf_size`.
                unsafe { data_off_slot.write_unaligned(data_off_u32) };
            }
            let dev = prov_ref.as_ptr();
            let raw_buf = block.into_raw();
            // SAFETY: `dev` is held by `prov_ref`; `raw_buf` lives across `send_query`.
            let answered = unsafe {
                send_query(
                    dev,
                    IRP_MN_QUERY_SINGLE_INSTANCE,
                    &ev_ref.target_guid,
                    raw_buf,
                    buf_size,
                )
            };
            let Some((status, written)) = answered else {
                return;
            };
            let _buf_guard = CompletedWmiBuf(raw_buf);
            if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
                // SAFETY: `raw_buf` holds at least 4 bytes.
                let needed = unsafe { raw_buf.cast::<u32>().read_unaligned() } as usize;
                if needed > buf_size && needed <= rules::MAX_EVENT_PAYLOAD_BYTES {
                    buf_size = needed;
                    continue;
                }
                break;
            }
            if nt_success(status) {
                let total = written.min(buf_size);
                if total < rules::WNODE_HEADER_SIZE {
                    break;
                }
                let mut resolved = Vec::new();
                if resolved.try_reserve_exact(total).is_err() {
                    return;
                }
                // SAFETY: `total <= buf_size` and `resolved` has reserved `total` bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        raw_buf.cast_const(),
                        resolved.as_mut_ptr(),
                        total,
                    );
                }
                // SAFETY: all `total` bytes were initialized by `copy_nonoverlapping`.
                unsafe { resolved.set_len(total) };
                if let Some(flag_slot) = resolved.get_mut(0x2C..0x30) {
                    let cur = u32::from_le_bytes([
                        flag_slot[0],
                        flag_slot[1],
                        flag_slot[2],
                        flag_slot[3],
                    ]);
                    flag_slot.copy_from_slice(&(cur | rules::WNODE_FLAG_EVENT_ITEM).to_le_bytes());
                }
                let _ = deliver_wmi_event(ev_ref.event_guid, prov_id, &resolved);
                return;
            }
            break;
        }
    }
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
            let dev_addr = device.as_ptr().addr();
            let to_enable: Vec<[u8; 16]> = {
                let notif = WMI_NOTIF.lock();
                guids
                    .iter()
                    .copied()
                    .filter(|g| notif.has_consumers(g))
                    .collect()
            };
            WMI.lock().registry.set_guids(dev_addr, guids);
            for g in to_enable {
                let _ = enqueue_event_work(EventWork::Control {
                    dev_addr,
                    guid: g,
                    enable: true,
                });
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
/// `WMIREG_FLAG_TRACE_PROVIDER` (`0x0001_0000`) and the trace-notification
/// bits (`0x00F0_0000`, WDK `wmistr.h`) masked from `IoWMIRegistrationControl`
/// actions.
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

/// Body of a `WMI_GUID_TYPE` object handed out by [`IoWMIOpenBlock`] and
/// `\Device\WMIDataDevice` `IOCTL_WMI_OPEN_GUID*`.
///
/// Begins with an unsignaled notification [`nk_ntabi::ke::KEVENT`] at offset 0
/// so `WmiGuid` handles satisfy `NtWaitForSingleObject` and
/// `NtAssociateWaitCompletionPacket` identically to Windows 10 19045.2006.
#[repr(C)]
pub(crate) struct WmiGuidBlock {
    event: Opaque<nk_ntabi::ke::KEVENT>,
    guid: [u8; 16],
}

const _: () = assert!(core::mem::offset_of!(WmiGuidBlock, event) == 0);

impl WmiGuidBlock {
    /// Allocate and initialize a `WmiGuidBlock` carrying `guid` with an
    /// unsignaled embedded notification event.
    pub(crate) fn create(guid: [u8; 16]) -> Option<ObRef<Self>> {
        let body = object::object::InitPinned::infallible(
            Self {
                event: Opaque::zeroed(),
                guid,
            },
            |placed| {
                placed.init_event(|blk| &blk.event, 0 /* NotificationEvent */, 0);
                Ok(())
            },
        );
        object::object::create_in_place(body)
    }

    /// The 16-byte WMI data-block GUID associated with this handle.
    pub(crate) const fn guid(&self) -> [u8; 16] {
        self.guid
    }
}

// SAFETY: `WMI_GUID_TYPE` bodies are `WmiGuidBlock` initialized before publication.
unsafe impl object::object::TypedBody for WmiGuidBlock {
    const TYPE: &'static object::object::ObjectType = &object::object::WMI_GUID_TYPE;
}

// SAFETY: `WmiGuidBlock` embeds `KEVENT` behind `Opaque` (synchronized by the
// dispatcher lock) and an immutable `[u8; 16]` written once at creation.
unsafe impl object::object::SafeBody for WmiGuidBlock {}

crate::define_right!(WmiGuidBlock =>
    pub(super) struct WmiGuidQuery = 0x0001;
    pub(super) struct WmiGuidNotification = 0x0004;
);

/// `WMI_GUID_TYPE` close procedure: when the last handle to a `WmiGuid` block
/// closes, complete any pending `IOCTL_WMI_RECEIVE_NOTIFICATIONS` IRPs watching
/// that block with `STATUS_INVALID_HANDLE` (matching Windows 10 19045.2006).
///
/// # Safety
/// Called by OB with a live `WmiGuidBlock` object pointer.
pub(crate) unsafe extern "C" fn guid_handle_closed(
    _process: *mut c_void,
    object: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    let woken = WMI_NOTIF.lock().on_block_closed(object.addr(), |irp_addr| {
        // SAFETY: `irp_addr` is a pended IRP held in `WMI_NOTIF` until its cancel
        // routine is atomically claimed.
        unsafe { irp::clear_cancel_routine(irp_addr as *mut IRP) }
    });
    for irp_addr in woken {
        // SAFETY: `clear_cancel_routine` returned `true`, transferring completion
        // ownership of this live IRP to us.
        let req = unsafe { irp::DrvIrp::from_driver(irp_addr as *mut IRP) };
        let _ = complete_wmi_irp(&req, STATUS_INVALID_HANDLE, 0);
    }
}

/// `WMI_GUID_TYPE` delete procedure: unregister the block from [`WMI_NOTIF`],
/// dropping any buffered events and completing any lingering waiters.
///
/// # Safety
/// Called by OB when `WmiGuidBlock`'s reference count reaches zero.
pub(crate) unsafe extern "C" fn guid_deleted(body: *mut c_void) {
    let (woken, disabled_guid) = WMI_NOTIF.lock().remove_block(body.addr(), |irp_addr| {
        // SAFETY: `irp_addr` is a pended IRP held in `WMI_NOTIF`.
        unsafe { irp::clear_cancel_routine(irp_addr as *mut IRP) }
    });
    for irp_addr in woken {
        // SAFETY: `clear_cancel_routine` returned `true`, transferring completion
        // ownership of this live IRP to us.
        let req = unsafe { irp::DrvIrp::from_driver(irp_addr as *mut IRP) };
        let _ = complete_wmi_irp(&req, STATUS_INVALID_HANDLE, 0);
    }
    if let Some(guid) = disabled_guid {
        notify_providers_event_state(guid, false);
    }
}

/// Write a [`rules::NotificationDelivery`] into a `METHOD_BUFFERED` IRP's
/// `SystemBuffer` and complete the IRP with `STATUS_SUCCESS`.
///
/// # Safety
/// `irp_ptr` is a live `IOCTL_WMI_RECEIVE_NOTIFICATIONS` IRP whose completion
/// ownership belongs exclusively to the caller, with `SystemBuffer` writable
/// for at least `WNODE_TOO_SMALL_SIZE` (and `bytes.len()` for `Event`).
unsafe fn complete_notification_delivery(irp_ptr: *mut IRP, delivery: rules::NotificationDelivery) {
    // SAFETY: caller guarantees exclusive ownership of live `irp_ptr`.
    let req = unsafe { irp::DrvIrp::from_driver(irp_ptr) };
    let sysbuf = req.system_buffer();
    if sysbuf.is_null() {
        let _ = complete_wmi_irp(&req, STATUS_INVALID_PARAMETER, 0);
        return;
    }
    match delivery {
        rules::NotificationDelivery::Event(bytes) => {
            // SAFETY: `NotificationHub` ensured `bytes.len() <= waiter.out_len`,
            // and `METHOD_BUFFERED` sized `SystemBuffer` to at least `out_len`.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), sysbuf.cast::<u8>(), bytes.len());
            }
            let _ = complete_wmi_irp(&req, STATUS_SUCCESS, bytes.len());
        }
        rules::NotificationDelivery::TooSmall {
            guid,
            provider_id,
            size_needed,
        } => {
            let small = rules::encode_wnode_too_small(&guid, provider_id, size_needed);
            // SAFETY: `IOCTL_WMI_RECEIVE_NOTIFICATIONS` verified `out_len >= 56`.
            unsafe {
                core::ptr::copy_nonoverlapping(small.as_ptr(), sysbuf.cast::<u8>(), small.len());
            }
            let _ = complete_wmi_irp(&req, STATUS_SUCCESS, small.len());
        }
    }
}

/// Fan out a kernel WMI event (`IoWMIWriteEvent`) to matching open user-mode
/// `WmiGuid` event blocks and wake any pending `IOCTL_WMI_RECEIVE_NOTIFICATIONS`
/// IRPs (callable at `<= DISPATCH_LEVEL`).
///
/// Returns `false` if no waiter was woken and at least one open consumer failed
/// to receive or buffer the event due to OOM (allowing `IoWMIWriteEvent` to
/// return `STATUS_INSUFFICIENT_RESOURCES` without freeing the caller's block).
pub(super) fn deliver_wmi_event(guid: [u8; 16], provider_id: u32, payload: &[u8]) -> bool {
    let outcome = WMI_NOTIF
        .lock()
        .publish_event(guid, provider_id, payload, |irp_addr| {
            // SAFETY: `irp_addr` is a pended IRP held in `WMI_NOTIF`.
            unsafe { irp::clear_cancel_routine(irp_addr as *mut IRP) }
        });
    let had_completions = !outcome.completions.is_empty();
    for (irp_addr, delivery) in outcome.completions {
        // SAFETY: `clear_cancel_routine` returned `true` inside `publish_event`.
        unsafe { complete_notification_delivery(irp_addr as *mut IRP, delivery) };
    }
    had_completions || !outcome.oom
}

/// Outcome of querying registered providers for `IRP_MN_QUERY_ALL_DATA`.
pub(super) enum QueryAllDataOutcome {
    Data(Vec<u8>),
    TooSmall { provider_id: u32, needed: u32 },
    NotFound,
    Err(NTSTATUS),
}

/// Look up the PnP device instance ID string for the PDO at the base of
/// `prov_ref`'s device stack, if any (used to synthesize PDO instance names
/// `<DeviceInstanceId>_N` on `WNODE_ALL_DATA` replies).
fn pdo_instance_base(prov_ref: &ObRef<DEVICE_OBJECT>) -> Option<alloc::string::String> {
    let dev = device::DevPtr::from_ref(prov_ref);
    let pdo_ref = device::attachment_base_ref(&dev);
    let addr = pdo_ref.as_ptr().addr();
    drop(pdo_ref);
    crate::pnp::node::get(addr).map(|node| node.instance)
}

/// Dispatch `IRP_MN_QUERY_ALL_DATA` to *every* registered provider for `guid`,
/// populate PDO instance names when `WNODE_FLAG_PDO_INSTANCE_NAMES` is left to
/// WMI, chain all provider replies via 8-byte aligned `WNODE_HEADER.Linkage`,
/// and report the full chained byte count when `caller_size` is too small.
pub(super) fn query_all_data_core(guid: &[u8; 16], caller_size: usize) -> QueryAllDataOutcome {
    let providers = referenced_providers(guid);
    if providers.is_empty() {
        return QueryAllDataOutcome::NotFound;
    }
    let buf_size = caller_size.max(0x100);
    let Ok(buf_size_u32) = u32::try_from(buf_size) else {
        return QueryAllDataOutcome::Err(STATUS_INVALID_PARAMETER);
    };
    let mut collected: Vec<Vec<u8>> = Vec::new();
    let mut total_needed = 0usize;
    let mut any_too_small = false;
    let mut first_prov_id: Option<u32> = None;
    let mut last_err: Option<NTSTATUS> = None;

    for (prov_ref, prov_id) in providers {
        let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(buf_size, TAG) else {
            return QueryAllDataOutcome::Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let buf = block.as_mut_ptr();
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
        let raw_buf = block.into_raw();
        // SAFETY: `dev` is held by `prov_ref`; `raw_buf` is `buf_size` bytes of pool
        // kept live across `send_query` (and intentionally leaked on `None` or SEH unwind).
        let answered = unsafe { send_query(dev, IRP_MN_QUERY_ALL_DATA, guid, raw_buf, buf_size) };
        let Some((status, written)) = answered else {
            return QueryAllDataOutcome::Err(STATUS_UNSUCCESSFUL);
        };
        let _buf_guard = CompletedWmiBuf(raw_buf);
        if status == STATUS_WMI_GUID_NOT_FOUND || status == STATUS_WMI_INSTANCE_NOT_FOUND {
            continue;
        }
        if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
            // SAFETY: `raw_buf` holds at least 4 bytes.
            let prov_needed = unsafe { raw_buf.cast::<u32>().read_unaligned() } as usize;
            let name_slack = pdo_instance_base(&prov_ref).map_or(0, |base| {
                // Conservative estimate for one `_0\0` PDO instance name entry.
                4 + 2 + (base.encode_utf16().count() + 3) * 2
            });
            if total_needed != 0 {
                total_needed = total_needed.next_multiple_of(8);
            }
            total_needed = total_needed
                .saturating_add(prov_needed)
                .saturating_add(name_slack);
            any_too_small = true;
            let _ = first_prov_id.get_or_insert(prov_id);
            continue;
        }
        if nt_success(status) {
            let total = written.min(buf_size);
            let mut raw = Vec::new();
            if raw.try_reserve_exact(total).is_err() {
                return QueryAllDataOutcome::Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            // SAFETY: `total <= buf_size` and `raw` has reserved `total` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(raw_buf.cast_const(), raw.as_mut_ptr(), total);
            }
            // SAFETY: all `total` bytes were initialized by `copy_nonoverlapping` above.
            unsafe { raw.set_len(total) };
            let node = match pdo_instance_base(&prov_ref) {
                Some(base) => match rules::append_pdo_instance_names(&raw, &base) {
                    Some(named) => named,
                    None => raw,
                },
                None => raw,
            };
            if total_needed != 0 {
                total_needed = total_needed.next_multiple_of(8);
            }
            total_needed = total_needed.saturating_add(node.len());
            let _ = first_prov_id.get_or_insert(prov_id);
            if !any_too_small {
                if collected.try_reserve(1).is_err() {
                    return QueryAllDataOutcome::Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                collected.push(node);
            }
            continue;
        }
        last_err = Some(status);
    }

    if let Some(prov_id) = first_prov_id {
        if any_too_small || total_needed > caller_size {
            return QueryAllDataOutcome::TooSmall {
                provider_id: prov_id,
                needed: u32::try_from(total_needed).unwrap_or(u32::MAX),
            };
        }
        return match rules::chain_wnode_all_data(&collected) {
            Some(chained) => QueryAllDataOutcome::Data(chained),
            None => QueryAllDataOutcome::Err(STATUS_INSUFFICIENT_RESOURCES),
        };
    }
    match last_err {
        Some(st) => QueryAllDataOutcome::Err(st),
        None => QueryAllDataOutcome::NotFound,
    }
}

/// `IRP_MJ_SYSTEM_CONTROL` query and event-control minor functions (`wmistr.h`).
pub(super) const IRP_MN_QUERY_ALL_DATA: u8 = 0;
pub(super) const IRP_MN_QUERY_SINGLE_INSTANCE: u8 = 1;
pub(super) const IRP_MN_ENABLE_EVENTS: u8 = 4;
pub(super) const IRP_MN_DISABLE_EVENTS: u8 = 5;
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

/// Windows 10 19045.2006 SDDL measured on `\Device\WMIDataDevice`.
const WMI_DATA_DEVICE_SDDL: &str =
    "O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)";

/// Windows 10 19045.2006 default SDDL measured on `WmiGuid` objects:
/// SYSTEM, Administrators, LOCAL SERVICE, and NETWORK SERVICE get `0x121FFF`
/// (`GENERIC_ALL` for `WmiGuid`); Built-in Users get only `0x800`
/// (`TRACELOG_REGISTER_GUIDS`).
const WMI_GUID_DEFAULT_SDDL: &str = "O:BAG:BAD:(A;;0x121fff;;;SY)(A;;0x800;;;BU)(A;;0x121fff;;;BA)(A;;0x121fff;;;LS)(A;;0x121fff;;;NS)";

/// Cached self-relative default security descriptor for `WmiGuid` objects.
static WMI_GUID_DEFAULT_SD: crate::lib::kcore::BootOnce<Vec<u8>> =
    crate::lib::kcore::BootOnce::new();

/// Create the kernel's built-in `\Driver\WMIxWDM`, `\Device\WMIDataDevice`,
/// and `\GLOBAL??\WMIDataDevice` symbolic link, matching Windows 10 19045.2006.
pub(crate) fn init_data_device() -> Result<(), &'static str> {
    const FILE_DEVICE_UNKNOWN: u32 = 0x22;
    const FILE_DEVICE_SECURE_OPEN: u32 = 0x100;
    const OWNER_GROUP_DACL: u32 = 0x7;

    let guid_sd = crate::lib::security::sddl::parse(WMI_GUID_DEFAULT_SDDL)
        .map_err(|_| "WMI_GUID_DEFAULT_SDDL failed to parse")?;
    let _ = WMI_GUID_DEFAULT_SD.init(guid_sd);

    let drv = super::driver::builtin_in("\\Driver\\", "WMIxWDM", |obj| {
        obj.set_dispatch(IRP_MJ_CREATE, wmi_data_success);
        obj.set_dispatch(IRP_MJ_CLEANUP, wmi_data_cleanup);
        obj.set_dispatch(IRP_MJ_CLOSE, wmi_data_success);
        obj.set_dispatch(IRP_MJ_DEVICE_CONTROL, wmi_data_ioctl);
    })
    .map_err(|_| "WMIxWDM driver object could not be made")?;

    let dev_name: Vec<u16> = "\\Device\\WMIDataDevice".encode_utf16().collect();
    // SAFETY: `drv` is the live built-in `WMIxWDM` driver object.
    let dev = unsafe {
        device::create_device(
            drv,
            0,
            &dev_name,
            FILE_DEVICE_UNKNOWN,
            FILE_DEVICE_SECURE_OPEN,
            false,
        )
    }
    .map_err(|_| "\\Device\\WMIDataDevice could not be made")?;

    let sd = crate::lib::security::sddl::parse(WMI_DATA_DEVICE_SDDL)
        .map_err(|_| "WMI_DATA_DEVICE_SDDL failed to parse")?;
    // SAFETY: `dev` is live and `sd` is a valid self-relative security descriptor.
    let st = unsafe {
        crate::security::set_object_security_by_pointer(
            dev.cast(),
            OWNER_GROUP_DACL,
            sd.as_ptr().cast(),
        )
    };
    if !nt_success(st) {
        return Err("\\Device\\WMIDataDevice security descriptor could not be set");
    }
    // SAFETY: `dev` was just created above.
    let dev_ptr = unsafe { device::DevPtr::from_raw(dev) };
    dev_ptr.clear_flags(DO_DEVICE_INITIALIZING);

    let link_name: Vec<u16> = "\\GLOBAL??\\WMIDataDevice".encode_utf16().collect();
    if !nt_success(object::insert_link(&link_name, &dev_name)) {
        return Err("\\GLOBAL??\\WMIDataDevice link could not be made");
    }
    Ok(())
}

fn complete_wmi_irp(req: &irp::DrvIrp<'_>, status: NTSTATUS, information: usize) -> NTSTATUS {
    req.set_status(status);
    req.set_information(information);
    // SAFETY: `req` is owned by our dispatch routine to complete.
    unsafe { irp::complete(req.as_ptr(), 0) };
    status
}

/// `IRP_MJ_CREATE` / `IRP_MJ_CLOSE` for `\Device\WMIDataDevice`.
///
/// # Safety
/// Called by the I/O manager with live `device` and `request`.
unsafe extern "C" fn wmi_data_success(_device: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `request` is a live `IRP` per the dispatch contract.
    let req = unsafe { irp::DrvIrp::from_driver(request) };
    complete_wmi_irp(&req, STATUS_SUCCESS, 0)
}

/// `IRP_MJ_CLEANUP` for `\Device\WMIDataDevice`: cancel all pending
/// `IOCTL_WMI_RECEIVE_NOTIFICATIONS` IRPs associated with the closing file.
///
/// # Safety
/// Called by the I/O manager with live `device` and `request`.
unsafe extern "C" fn wmi_data_cleanup(_device: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `request` is a live `IRP` per the dispatch contract.
    let req = unsafe { irp::DrvIrp::from_driver(request) };
    let file_addr = req
        .current_location()
        .map_or(0, |loc| loc.file_object().addr());
    if file_addr != 0 {
        let cancelled = WMI_NOTIF.lock().drain_file_waiters(file_addr, |irp_addr| {
            // SAFETY: `irp_addr` is a pended IRP held in `WMI_NOTIF`.
            unsafe { irp::clear_cancel_routine(irp_addr as *mut IRP) }
        });
        for irp_addr in cancelled {
            // SAFETY: `clear_cancel_routine` returned `true`.
            let pended = unsafe { irp::DrvIrp::from_driver(irp_addr as *mut IRP) };
            let _ = complete_wmi_irp(&pended, STATUS_CANCELLED, 0);
        }
    }
    complete_wmi_irp(&req, STATUS_SUCCESS, 0)
}

/// Cancel routine for pended `IOCTL_WMI_RECEIVE_NOTIFICATIONS` IRPs.
///
/// Releases `CancelLock` before locking `WMI_NOTIF` so lock rank ordering is
/// preserved, removes the waiter entry if still present, and completes the IRP
/// with `STATUS_CANCELLED`.
///
/// # Safety
/// Called by `IoCancelIrp` with the cancel spinlock held and exclusive
/// completion ownership of `request`.
unsafe extern "C" fn cancel_wmi_notification(_device: *mut DEVICE_OBJECT, request: *mut IRP) {
    // SAFETY: `request` is a live IRP handed to this cancel routine by `IoCancelIrp`.
    let req = unsafe { irp::DrvIrp::from_driver(request) };
    irp::release_cancel_lock(req.cancel_irql());
    let _ = WMI_NOTIF.lock().remove_waiter(request.addr());
    let _ = complete_wmi_irp(&req, STATUS_CANCELLED, 0);
}

/// WMI user-mode IOCTL codes on `\Device\WMIDataDevice` (`wmiumkm.h`).
const IOCTL_WMI_QUERY_ALL_DATA: u32 = 0x0022_4000;
const IOCTL_WMI_OPEN_GUID: u32 = 0x0022_4108;
const IOCTL_WMI_OPEN_GUID_FOR_QUERYSET: u32 = 0x0022_413C;
const IOCTL_WMI_OPEN_GUID_FOR_EVENTS: u32 = 0x0022_4140;
const IOCTL_WMI_RECEIVE_NOTIFICATIONS: u32 = 0x0022_8144;

/// Parse a `\WmiGuid\<GUID>` object name (with or without `{}`) into raw GUID bytes.
fn parse_wmi_guid_name(name: &[u16]) -> Option<[u8; 16]> {
    const PREFIX: &[u8] = b"\\wmiguid\\";
    if name.len() < PREFIX.len() + 36 {
        return None;
    }
    for (&u, &b) in name[..PREFIX.len()].iter().zip(PREFIX) {
        if u8::try_from(u).ok()?.to_ascii_lowercase() != b {
            return None;
        }
    }
    let tail = &name[PREFIX.len()..];
    let parsed = if tail.len() == 36 {
        crate::lib::rtl::convert::guid_from_text(
            core::iter::once(u16::from(b'{'))
                .chain(tail.iter().copied())
                .chain(core::iter::once(u16::from(b'}'))),
        )?
    } else if tail.len() == 38 {
        crate::lib::rtl::convert::guid_from_text(tail.iter().copied())?
    } else {
        return None;
    };
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&parsed.0.to_le_bytes());
    bytes[4..6].copy_from_slice(&parsed.1.to_le_bytes());
    bytes[6..8].copy_from_slice(&parsed.2.to_le_bytes());
    bytes[8..16].copy_from_slice(&parsed.3);
    Some(bytes)
}

/// Format a raw 16-byte GUID into the lowercase `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`
/// value name used under `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Security`.
fn format_guid_ascii(guid: &[u8; 16]) -> [u8; 36] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b'-'; 36];
    let mut put = |pos: usize, b: u8| {
        out[pos] = HEX[usize::from(b >> 4)];
        out[pos + 1] = HEX[usize::from(b & 0xF)];
    };
    // Data1 (little-endian u32 -> 8 hex chars at 0..8)
    put(0, guid[3]);
    put(2, guid[2]);
    put(4, guid[1]);
    put(6, guid[0]);
    // Data2 (little-endian u16 -> 4 hex chars at 9..13)
    put(9, guid[5]);
    put(11, guid[4]);
    // Data3 (little-endian u16 -> 4 hex chars at 14..18)
    put(14, guid[7]);
    put(16, guid[6]);
    // Data4[0..2] (big-endian -> 4 hex chars at 19..23)
    put(19, guid[8]);
    put(21, guid[9]);
    // Data4[2..8] (big-endian -> 12 hex chars at 24..36)
    for i in 0..6 {
        put(24 + i * 2, guid[10 + i]);
    }
    out
}

/// Look up an optional per-GUID security descriptor in
/// `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Security`.
///
/// Matches Windows 10 19045.2006 (verified via black-box oracle): a valid
/// `REG_BINARY` self-relative descriptor overrides the default, while an
/// absent key/value or a malformed/non-`REG_BINARY` value returns `Ok(None)`
/// so the caller falls back to `WMI_GUID_DEFAULT_SD`. Transient registry read
/// errors (e.g. `STATUS_INSUFFICIENT_RESOURCES`) propagate so callers fail
/// closed instead of bypassing a valid override under low memory.
fn registry_guid_sd(guid: &[u8; 16]) -> Result<Option<Vec<u8>>, NtError> {
    const WMI_SECURITY_KEY: &str = "Machine\\System\\CurrentControlSet\\Control\\WMI\\Security";
    const REG_BINARY: u32 = 3;
    let ascii = format_guid_ascii(guid);
    let Ok(name) = core::str::from_utf8(&ascii) else {
        return Ok(None);
    };
    match crate::registry::read(WMI_SECURITY_KEY, name) {
        Ok((kind, bytes)) => Ok((kind == REG_BINARY
            && crate::lib::security::parse_relative(&bytes).is_some())
        .then_some(bytes)),
        Err(err)
            if err == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
                || err == nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Handle `IOCTL_WMI_OPEN_GUID{,_FOR_QUERYSET,_FOR_EVENTS}` (`WMIOPENGUIDBLOCK`):
/// `{ POBJECT_ATTRIBUTES ObjectAttributes; ACCESS_MASK DesiredAccess; HANDLE Handle; }`.
fn open_guid_ioctl(
    req: &irp::DrvIrp<'_>,
    code: u32,
    in_len: u32,
    out_len: u32,
) -> (NTSTATUS, usize) {
    const OWNER_GROUP_DACL: u32 = 0x7;
    const SACL_SECURITY_INFORMATION: u32 = 0x8;
    let sysbuf = req.system_buffer();
    if sysbuf.is_null() || in_len < 24 || out_len < 24 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let base = sysbuf.cast::<u8>();
    // SAFETY: `METHOD_BUFFERED` guarantees `SystemBuffer` holds at least `in_len` (24) bytes.
    let oa_raw = unsafe { base.cast::<u64>().read_unaligned() };
    // SAFETY: offset 8..12 is within the 24-byte buffered `WMIOPENGUIDBLOCK`.
    let desired_access = unsafe { base.wrapping_add(8).cast::<u32>().read_unaligned() };
    let oa_addr = crate::rt::usize_from_u64(oa_raw);
    // SAFETY: `req.as_ptr()` is a live IRP.
    let mode = unsafe { irp::requestor_mode(req.as_ptr()) };
    // SAFETY: for `KernelMode`, the IRP issuer guarantees `WMIOPENGUIDBLOCK.ObjectAttributes`
    // is null or a valid kernel `OBJECT_ATTRIBUTES`; for `UserMode`, `capture_irp_object_attributes`
    // probes and fault-copies all user pointers.
    let captured =
        match unsafe { crate::syscall::capture::capture_irp_object_attributes(oa_addr, mode) } {
            Ok(Some(oa)) => oa,
            Ok(None) => return (STATUS_INVALID_PARAMETER, 0),
            Err(e) => return (e.as_raw(), 0),
        };
    if let Err(e) = captured.validate_for(&object::object::WMI_GUID_TYPE) {
        return (e.as_raw(), 0);
    }
    let Some(name) = captured.name() else {
        return (STATUS_INVALID_PARAMETER, 0);
    };
    let Some(guid) = parse_wmi_guid_name(name) else {
        return (STATUS_OBJECT_NAME_INVALID, 0);
    };
    // Windows 10 19045.2006 requires a registered provider for query/set opens
    // (`IOCTL_WMI_OPEN_GUID_FOR_QUERYSET`, `0x22413C`), while allowing event
    // (`0x224140`) and generic (`0x224108`) opens before a provider registers.
    if code == IOCTL_WMI_OPEN_GUID_FOR_QUERYSET && !WMI.lock().registry.registers(&guid) {
        return (STATUS_WMI_GUID_NOT_FOUND, 0);
    }
    let custom_sd = match registry_guid_sd(&guid) {
        Ok(sd) => sd,
        Err(e) => return (e.as_raw(), 0),
    };
    let Some(sd_bytes) = custom_sd
        .as_deref()
        .or_else(|| WMI_GUID_DEFAULT_SD.try_get().map(Vec::as_slice))
    else {
        return (STATUS_ACCESS_DENIED, 0);
    };
    let force_access_check = (captured.attributes() & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0;
    let granted = match crate::security::access::check_current_subject_with_prev(
        Some(sd_bytes),
        object::object::WMI_GUID_TYPE.generic_mapping_copy(),
        desired_access,
        0,
        mode,
        force_access_check,
    ) {
        Ok(access) => object::object::WMI_GUID_TYPE.handle_access(access),
        Err(e) => return (e.as_raw(), 0),
    };
    let Some(obj) = WmiGuidBlock::create(guid) else {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    };
    let has_sacl =
        crate::lib::security::parse_relative(sd_bytes).is_some_and(|d| d.sacl().is_some());
    let sd_info = OWNER_GROUP_DACL
        | if has_sacl {
            SACL_SECURITY_INFORMATION
        } else {
            0
        };
    // SAFETY: `obj` is a freshly created `WMI_GUID_TYPE` object and `sd_bytes`
    // is a validated self-relative security descriptor.
    let sd_st = unsafe {
        crate::security::set_object_security_by_pointer(
            obj.as_ptr().cast(),
            sd_info,
            sd_bytes.as_ptr().cast(),
        )
    };
    if !nt_success(sd_st) {
        return (sd_st, 0);
    }
    if (captured.attributes() & nk_ntabi::ob::OBJ_EXCLUSIVE) != 0 {
        // SAFETY: `obj` is a freshly created `WMI_GUID_TYPE` object not yet published.
        unsafe {
            object::object::set_exclusive(
                obj.as_ptr().cast(),
                crate::process::process::current_process_seq(),
            )
        };
    }
    let attrs = crate::lib::object::handles::Attributes::requested(captured.attributes());
    let kernel_handle =
        !mode.is_user() && (captured.attributes() & nk_ntabi::ob::OBJ_KERNEL_HANDLE != 0);
    // Register for event buffering only when the caller was actually granted
    // `WMIGUID_NOTIFICATION`; unprivileged opens granted only e.g. `0x800`
    // (`TRACELOG_REGISTER_GUIDS`) cannot drain events and must not buffer them.
    let mut notify_enable_guid = None;
    if (granted & WMIGUID_NOTIFICATION) != 0 {
        let reg = WMI_NOTIF.lock().register_block(obj.as_ptr().addr(), guid);
        if !reg.registered {
            return (STATUS_INSUFFICIENT_RESOURCES, 0);
        }
        if reg.first_for_guid {
            notify_enable_guid = Some(guid);
        }
    }
    let pending =
        match object::handle::PendingHandle::reserve_typed(&obj, granted, attrs, kernel_handle) {
            Ok(p) => p,
            Err(e) => return (e.as_raw(), 0),
        };
    let handle = match pending.publish() {
        Ok(h) => h,
        Err(e) => return (e.as_raw(), 0),
    };
    if let Some(g) = notify_enable_guid {
        notify_providers_event_state(g, true);
    }
    // SAFETY: offset 16..24 is within the 24-byte buffered `WMIOPENGUIDBLOCK`.
    unsafe {
        base.wrapping_add(16)
            .cast::<u64>()
            .write_unaligned(handle.as_u64())
    };
    (STATUS_SUCCESS, 24)
}

/// Handle `IOCTL_WMI_QUERY_ALL_DATA` (`0x224000`) on `\Device\WMIDataDevice`.
///
/// Matches Windows 10 19045.2006 (verified via black-box oracle):
/// - `in_len < 48` (`sizeof(WNODE_HEADER)`) or `WNODE_FLAG_ALL_DATA` unset ->
///   `STATUS_UNSUCCESSFUL`.
/// - `out_len < 72` (`sizeof(WNODE_ALL_DATA)`) -> `STATUS_BUFFER_TOO_SMALL`.
/// - `WNODE_HEADER.KernelHandle` (offset `0x10`) must be a valid `WmiGuid`
///   handle with `WMIGUID_QUERY` (`0x1`) access (`STATUS_INVALID_HANDLE` /
///   `STATUS_ACCESS_DENIED`).
/// - If the provider's `WNODE_ALL_DATA` exceeds `out_len`, writes a 56-byte
///   `WNODE_TOO_SMALL` (`Flags = WNODE_FLAG_TOO_SMALL`) and completes with
///   `STATUS_SUCCESS` and `Information = 56`.
fn query_all_data_ioctl(
    req: &irp::DrvIrp<'_>,
    rq: &crate::syscall::capture::Requestor<'_>,
    in_len: u32,
    out_len: u32,
) -> (NTSTATUS, usize) {
    let sysbuf = req.system_buffer();
    if sysbuf.is_null() || (in_len as usize) < rules::WNODE_HEADER_SIZE {
        return (STATUS_UNSUCCESSFUL, 0);
    }
    if (out_len as usize) < rules::WNODE_ALL_DATA_HEADER_SIZE {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let mut hdr = [0u8; rules::WNODE_HEADER_SIZE];
    // SAFETY: `METHOD_BUFFERED` guarantees `SystemBuffer` holds at least `in_len >= 48` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(sysbuf.cast::<u8>(), hdr.as_mut_ptr(), hdr.len());
    }
    let Some(raw_handle) = rules::parse_query_all_data_input(&hdr) else {
        return (STATUS_UNSUCCESSFUL, 0);
    };
    let blk = match object::handle::lookup::<WmiGuidBlock, WmiGuidQuery>(
        nk_ntabi::ob::Handle::from_u64(raw_handle),
        rq,
    ) {
        Ok(found) => found,
        Err(e) if e == nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH) => {
            return (STATUS_INVALID_HANDLE, 0);
        }
        Err(e) => return (e.as_raw(), 0),
    };
    let guid = blk.guid();
    match query_all_data_core(&guid, out_len as usize) {
        QueryAllDataOutcome::Data(bytes) => {
            let n = bytes.len().min(out_len as usize);
            // SAFETY: `METHOD_BUFFERED` guarantees `SystemBuffer` is writable for `out_len >= n` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), sysbuf.cast::<u8>(), n);
            }
            (STATUS_SUCCESS, n)
        }
        QueryAllDataOutcome::TooSmall {
            provider_id,
            needed,
        } => {
            let small = rules::encode_wnode_too_small(&guid, provider_id, needed);
            // SAFETY: `out_len >= 72 >= 56` (`WNODE_TOO_SMALL_SIZE`).
            unsafe {
                core::ptr::copy_nonoverlapping(small.as_ptr(), sysbuf.cast::<u8>(), small.len());
            }
            (STATUS_SUCCESS, small.len())
        }
        QueryAllDataOutcome::NotFound => (STATUS_WMI_GUID_NOT_FOUND, 0),
        QueryAllDataOutcome::Err(st) => (st, 0),
    }
}

/// Dispatch outcome for [`receive_notifications_ioctl`].
enum WmiIoctlDispatch {
    Complete(NTSTATUS, usize),
    AlreadyCompleted(NTSTATUS),
    Pending,
}

/// Handle `IOCTL_WMI_RECEIVE_NOTIFICATIONS` (`0x228144`) on `\Device\WMIDataDevice`.
fn receive_notifications_ioctl(
    req: &irp::DrvIrp<'_>,
    rq: &crate::syscall::capture::Requestor<'_>,
    in_len: u32,
    out_len: u32,
) -> WmiIoctlDispatch {
    let sysbuf = req.system_buffer();
    if sysbuf.is_null() {
        return WmiIoctlDispatch::Complete(STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    let mut in_copy = Vec::new();
    let in_size = in_len as usize;
    if in_size < rules::WMI_RECEIVE_MIN_IN || (out_len as usize) < rules::WNODE_TOO_SMALL_SIZE {
        return WmiIoctlDispatch::Complete(STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    let max_in = 8usize.saturating_add(rules::WMI_RECEIVE_MAX_HANDLES.saturating_mul(8));
    if in_size > max_in {
        return WmiIoctlDispatch::Complete(STATUS_INVALID_PARAMETER, 0);
    }
    if in_copy.try_reserve_exact(in_size).is_err() {
        return WmiIoctlDispatch::Complete(STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    // SAFETY: `METHOD_BUFFERED` guarantees `SystemBuffer` holds `in_size` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(sysbuf.cast::<u8>(), in_copy.as_mut_ptr(), in_size);
    }
    // SAFETY: all `in_size` bytes were initialized by `copy_nonoverlapping`.
    unsafe {
        in_copy.set_len(in_size);
    }
    let raw_handles = match rules::parse_receive_notifications_input(&in_copy, out_len as usize) {
        Ok(h) => h,
        Err(rules::ReceiveParseError::InvalidDeviceRequest) => {
            return WmiIoctlDispatch::Complete(STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        Err(rules::ReceiveParseError::InvalidParameter) => {
            return WmiIoctlDispatch::Complete(STATUS_INVALID_PARAMETER, 0);
        }
        Err(rules::ReceiveParseError::InsufficientResources) => {
            return WmiIoctlDispatch::Complete(STATUS_INSUFFICIENT_RESOURCES, 0);
        }
    };
    let mut held_blocks: Vec<ObRef<WmiGuidBlock>> = Vec::new();
    let mut watched_addrs: Vec<usize> = Vec::new();
    if held_blocks.try_reserve_exact(raw_handles.len()).is_err()
        || watched_addrs.try_reserve_exact(raw_handles.len()).is_err()
    {
        return WmiIoctlDispatch::Complete(STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    for raw_h in raw_handles {
        let blk = match object::handle::lookup::<WmiGuidBlock, WmiGuidNotification>(
            nk_ntabi::ob::Handle::from_u64(raw_h),
            rq,
        ) {
            Ok(found) => found.into_inner(),
            Err(e) if e == nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH) => {
                return WmiIoctlDispatch::Complete(STATUS_INVALID_HANDLE, 0);
            }
            Err(e) => return WmiIoctlDispatch::Complete(e.as_raw(), 0),
        };
        watched_addrs.push(blk.as_ptr().addr());
        held_blocks.push(blk);
    }
    let file_addr = req
        .current_location()
        .map_or(0, |loc| loc.file_object().addr());
    let mut newly_enabled: Vec<[u8; 16]> = Vec::new();
    let immediate_or_err = {
        let mut hub = WMI_NOTIF.lock();
        // Ensure every watched block is registered even if opened via KernelMode
        // `IoWMIOpenBlock` or without `IOCTL_WMI_OPEN_GUID_FOR_EVENTS`.
        for blk in &held_blocks {
            let reg = hub.register_block(blk.as_ptr().addr(), blk.guid());
            if !reg.registered {
                return WmiIoctlDispatch::Complete(STATUS_INSUFFICIENT_RESOURCES, 0);
            }
            if reg.first_for_guid && newly_enabled.try_reserve(1).is_ok() {
                newly_enabled.push(blk.guid());
            }
        }
        if let Some(delivery) = hub.try_dequeue_for(&watched_addrs, out_len as usize) {
            Some(Ok(delivery))
        } else {
            if !hub.enqueue_waiter(
                req.as_ptr().addr(),
                file_addr,
                out_len as usize,
                watched_addrs,
            ) {
                return WmiIoctlDispatch::Complete(STATUS_INSUFFICIENT_RESOURCES, 0);
            }
            if let Some(loc) = req.current_location() {
                loc.or_control(SL_PENDING_RETURNED);
            }
            // SAFETY: `req` is live, pending in `WMI_NOTIF`, and has no cancel routine yet.
            let installed =
                unsafe { irp::install_cancel_routine(req.as_ptr(), cancel_wmi_notification) };
            (installed == irp::CancelInstall::AlreadyCancelled).then(|| {
                let _ = hub.remove_waiter(req.as_ptr().addr());
                Err(STATUS_CANCELLED)
            })
        }
    };
    drop(held_blocks);
    for g in newly_enabled {
        notify_providers_event_state(g, true);
    }
    match immediate_or_err {
        Some(Ok(delivery)) => {
            // SAFETY: `req` was not marked pending; we own completing it synchronously.
            unsafe { complete_notification_delivery(req.as_ptr(), delivery) };
            WmiIoctlDispatch::AlreadyCompleted(STATUS_SUCCESS)
        }
        Some(Err(st)) => {
            let _ = complete_wmi_irp(req, st, 0);
            // `SL_PENDING_RETURNED` was set before `AlreadyCancelled`; WDM requires returning `STATUS_PENDING`.
            WmiIoctlDispatch::AlreadyCompleted(STATUS_PENDING)
        }
        None => WmiIoctlDispatch::Pending,
    }
}

/// `IRP_MJ_DEVICE_CONTROL` for `\Device\WMIDataDevice`.
///
/// # Safety
/// Called by the I/O manager with live `device` and `request`.
unsafe extern "C" fn wmi_data_ioctl(_device: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `request` is a live `IRP` per the dispatch contract.
    let req = unsafe { irp::DrvIrp::from_driver(request) };
    let Some(loc) = req.current_location() else {
        return complete_wmi_irp(&req, STATUS_INVALID_DEVICE_REQUEST, 0);
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IOCTL parameters occupy the low 32 bits of IO_STACK_LOCATION slots"
    )]
    let (out_len, in_len, code) = (
        loc.param(0) as u32,
        loc.param(1) as u32,
        loc.param(2) as u32,
    );
    // SAFETY: `request` is a live IRP per the dispatch contract.
    let mode = unsafe { irp::requestor_mode(request) };
    // SAFETY: `mode` is this IRP's actual `RequestorMode`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(mode) };
    if code == IOCTL_WMI_RECEIVE_NOTIFICATIONS {
        return match receive_notifications_ioctl(&req, &rq, in_len, out_len) {
            WmiIoctlDispatch::Complete(status, info) => complete_wmi_irp(&req, status, info),
            WmiIoctlDispatch::AlreadyCompleted(status) => status,
            WmiIoctlDispatch::Pending => STATUS_PENDING,
        };
    }
    let (status, info) = match code {
        IOCTL_WMI_QUERY_ALL_DATA => query_all_data_ioctl(&req, &rq, in_len, out_len),
        IOCTL_WMI_OPEN_GUID | IOCTL_WMI_OPEN_GUID_FOR_QUERYSET | IOCTL_WMI_OPEN_GUID_FOR_EVENTS => {
            open_guid_ioctl(&req, code, in_len, out_len)
        }
        _ => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "wmi: WMIDataDevice ioctl={code:#x} in={in_len} out={out_len} pid={}",
                    crate::process::process::current_pid()
                );
            }
            (STATUS_INVALID_DEVICE_REQUEST, 0)
        }
    };
    complete_wmi_irp(&req, status, info)
}
