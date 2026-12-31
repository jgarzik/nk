//! Hardware errors (WHEA): the sources of them that drivers register.
//!
//! A source is a descriptor in a pool block of its own (`Descriptor`), which
//! drivers are handed and may read, and an entry in `SOURCES.table`, which is
//! NK's and says what state the source is really in. An error a source reports
//! becomes an error record, whose summary goes to the boot log; a fatal one
//! stops the system. The rules and the numbers are `crate::lib::hwerror`'s;
//! `doc/design/system.md` ("Hardware errors") says what NK does.

#![allow(non_snake_case)]

pub(crate) mod exports;

use crate::foreign::ForeignSlice;
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
use crate::kcore::{Rank, SpinLock, bugcheck, irql, time, wait};
use crate::lib::hwerror::{Configurations, InsertError, Report, Retire, Source, Table};
use crate::memory::pool;
use crate::object::object::Opaque;
use alloc::vec::Vec;
use core::cell::{Cell, UnsafeCell};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::ex::GUID;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    STATUS_SUCCESS, nt_success,
};
use nk_ntabi::whea::{
    WHEA_DEVICE_DRIVER_DESCRIPTOR, WHEA_ERR_SRC_STATE_REMOVE_PENDING, WHEA_ERR_SRC_STATE_REMOVED,
    WHEA_ERR_SRC_STATE_STARTED, WHEA_ERR_SRC_STATE_STOPPED, WHEA_ERR_SRC_TYPE_DEVICE_DRIVER,
    WHEA_ERROR_SOURCE_CONFIGURATION_DEVICE_DRIVER, WHEA_ERROR_SOURCE_DESCRIPTOR, WheaCorrectFn,
    WheaUninitFn,
};

/// The pool tag of a source's descriptor: Windows' tag for a source.
const TAG_SOURCE: u32 = u32::from_le_bytes(*b"Whea");
/// The bytes of the kernel's state for one report packet.
const PACKET_STATE: usize = 0x68;
/// Byte size of `WHEA_ERROR_SOURCE_DESCRIPTOR`.
const DESC_SIZE: usize = size_of::<WHEA_ERROR_SOURCE_DESCRIPTOR>();

type DescriptorSlot = Opaque<[u8; DESC_SIZE]>;

/// Published, never-freed WHEA descriptor block (`&'static Opaque<[u8; DESC_SIZE]>`).
///
/// `Copy + Send + Sync` with zero `unsafe impl`s: `WheaGetErrorSource` hands
/// its raw pointer out to drivers, and descriptors stay allocated for the
/// lifetime of the system as on Windows.
#[derive(Clone, Copy)]
pub(super) struct Descriptor(&'static DescriptorSlot);

impl Descriptor {
    #[inline]
    pub(super) fn as_ptr(self) -> *mut WHEA_ERROR_SOURCE_DESCRIPTOR {
        self.0.as_ptr().cast()
    }

    #[inline]
    fn base(self) -> *mut u8 {
        self.0.as_ptr().cast()
    }

    fn write_state(self, state: u32) {
        let state_ptr = self
            .base()
            .wrapping_add(core::mem::offset_of!(WHEA_ERROR_SOURCE_DESCRIPTOR, State))
            .cast::<u32>();
        // SAFETY: `&'static DescriptorSlot` is a live, interior-mutable 972-byte descriptor.
        unsafe { state_ptr.write_unaligned(state) };
    }

    fn read_driver(self) -> WHEA_DEVICE_DRIVER_DESCRIPTOR {
        let driver_ptr = self
            .base()
            .wrapping_add(core::mem::offset_of!(WHEA_ERROR_SOURCE_DESCRIPTOR, Info))
            .cast::<WHEA_DEVICE_DRIVER_DESCRIPTOR>();
        // SAFETY: `&'static DescriptorSlot` is live; copy by value since drivers may write it.
        unsafe { driver_ptr.read_unaligned() }
    }

    fn read_max_raw(self) -> u32 {
        let max_raw_ptr = self
            .base()
            .wrapping_add(core::mem::offset_of!(
                WHEA_ERROR_SOURCE_DESCRIPTOR,
                MaxRawDataLength
            ))
            .cast::<u32>();
        // SAFETY: `&'static DescriptorSlot` is a live 972-byte descriptor.
        unsafe { max_raw_ptr.read_unaligned() }
    }

    fn clear_packet_ptrs(self) {
        let driver_base = self
            .base()
            .wrapping_add(core::mem::offset_of!(WHEA_ERROR_SOURCE_DESCRIPTOR, Info));
        let pkt_buf_ptr = driver_base
            .wrapping_add(core::mem::offset_of!(
                WHEA_DEVICE_DRIVER_DESCRIPTOR,
                PacketBuffer
            ))
            .cast::<*mut u8>();
        let pkt_state_ptr = driver_base
            .wrapping_add(core::mem::offset_of!(
                WHEA_DEVICE_DRIVER_DESCRIPTOR,
                PacketStateBuffer
            ))
            .cast::<*mut u8>();
        // SAFETY: `&'static DescriptorSlot` is live and removal owns packet teardown.
        unsafe { pkt_buf_ptr.write_unaligned(core::ptr::null_mut()) };
        // SAFETY: `&'static DescriptorSlot` is live and removal owns packet teardown.
        unsafe { pkt_state_ptr.write_unaligned(core::ptr::null_mut()) };
    }

    fn source_guid_addr(self) -> usize {
        self.base()
            .wrapping_add(
                core::mem::offset_of!(WHEA_ERROR_SOURCE_DESCRIPTOR, Info)
                    + core::mem::offset_of!(WHEA_DEVICE_DRIVER_DESCRIPTOR, SourceGuid),
            )
            .addr()
    }
}

/// Kernel-owned packet or state buffer allocated for a device-driver error
/// source. Wrapping `UnsafeCell<u8>` makes it automatically `Send`, permits
/// driver writes through exported raw pointers without aliasing UB, and frees
/// automatically via RAII outside `HIGH_LEVEL` locks.
struct PacketBuffer(Vec<UnsafeCell<u8>>);

impl PacketBuffer {
    fn try_alloc_zeroed(len: usize) -> Result<Self, NTSTATUS> {
        let mut v = Vec::new();
        v.try_reserve_exact(len)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        v.resize_with(len, || UnsafeCell::new(0));
        Ok(Self(v))
    }

    #[inline]
    fn as_mut_ptr(&self) -> *mut u8 {
        self.0.as_ptr().cast::<u8>().cast_mut()
    }
}

/// Kernel-allocated packet and packet-state buffers for a device-driver source.
struct PacketStorage {
    _buffer: PacketBuffer,
    _states: PacketBuffer,
}

/// Kernel-private metadata stored per error source in `SOURCES.table`.
pub(super) struct SourceMeta {
    /// Published descriptor (`None` while `Stopped`, `Some` once `Started`).
    pub(super) descriptor: Option<Descriptor>,
    /// Private copy of a device-driver source's `Uninitialize` callback so
    /// removal never reads it back from driver-writable descriptor memory.
    driver_uninit: DriverFn<WheaUninitFn>,
    /// Kernel-owned packet/state buffers, dropped strictly outside `SOURCES`.
    packets: Option<PacketStorage>,
}

/// The sources, the descriptors of removed ones, and the routines
/// configured for each kind of source.
pub(super) struct Sources {
    pub(super) table: Table<SourceMeta>,
    pub(super) configurations: Configurations,
    /// Descriptors of sources since removed. They stay allocated, as on
    /// Windows: `WheaGetErrorSource` gave their addresses out.
    kept: usize,
}

pub(super) static SOURCES: SpinLock<Sources> = SpinLock::new(
    Rank::WheaSources,
    Sources {
        table: Table::new(),
        configurations: Configurations::new(),
        kept: 0,
    },
);

/// Insert a new source into `SOURCES` without performing any pool allocation
/// or deallocation while holding the `HIGH_LEVEL` `Rank::WheaSources` lock.
fn insert_source(kind: u32, context: usize, mut meta: SourceMeta) -> Result<u32, NTSTATUS> {
    loop {
        let need = {
            let mut sources = SOURCES.lock();
            match sources.table.insert_reserved(kind, context, meta) {
                Ok(id) => return Ok(id),
                Err((InsertError::Exhausted, returned_meta)) => {
                    drop(sources);
                    drop(returned_meta);
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                Err((InsertError::NeedCapacity, returned_meta)) => {
                    meta = returned_meta;
                    let Some(cap) = sources.table.next_capacity() else {
                        drop(sources);
                        drop(meta);
                        return Err(STATUS_INSUFFICIENT_RESOURCES);
                    };
                    cap
                }
            }
        };
        let mut grown: Vec<Source<SourceMeta>> = Vec::new();
        grown
            .try_reserve_exact(need)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let old = {
            let mut sources = SOURCES.lock();
            let old = sources.table.swap_backing(grown);
            match sources.table.insert_reserved(kind, context, meta) {
                Ok(id) => {
                    drop(sources);
                    drop(old);
                    return Ok(id);
                }
                Err((InsertError::Exhausted, returned_meta)) => {
                    drop(sources);
                    drop(old);
                    drop(returned_meta);
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                Err((InsertError::NeedCapacity, returned_meta)) => {
                    meta = returned_meta;
                    old
                }
            }
        };
        drop(old);
    }
}

#[cfg(feature = "selftest")]
/// The pool memory held for good, as `(blocks, bytes)`: the table, and
/// the descriptors of removed sources. A leak check must not count it
/// as lost.
pub(crate) fn storage() -> (usize, usize) {
    let sources = SOURCES.lock();
    let table = sources.table.storage();
    (
        sources.kept + usize::from(table != 0),
        sources.kept * DESC_SIZE + table,
    )
}

/// The `Correct` of a device driver source's descriptor: the bytes of a
/// section of its records.
///
/// # Safety
/// `descriptor` points to a readable descriptor; `section_length` points to a
/// writable `u32`.
unsafe extern "C" fn correct_device_driver(
    descriptor: *mut WHEA_ERROR_SOURCE_DESCRIPTOR,
    section_length: *mut u32,
) -> NTSTATUS {
    if descriptor.is_null() || section_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let max_raw_ptr = descriptor
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            WHEA_ERROR_SOURCE_DESCRIPTOR,
            MaxRawDataLength
        ))
        .cast::<u32>();
    // SAFETY: `descriptor` is non-null and readable per `Correct` callback contract.
    let raw = unsafe { max_raw_ptr.read_unaligned() };
    // SAFETY: `section_length` is non-null and writable per `Correct` callback contract.
    unsafe {
        section_length.write_unaligned(crate::lib::hwerror::device_driver_section_length(raw))
    };
    STATUS_SUCCESS
}

/// RAII rollback guard for [`add`]: owns the uncommitted descriptor block and
/// optional packet buffers inside `seh::drop_on_unwind` so normal failure or an
/// SEH unwind from `Correct`/`Initialize` removes the `STOPPED` entry from
/// `SOURCES.table` and frees all pool blocks at `PASSIVE_LEVEL`.
struct PendingSource {
    id: u32,
    desc_ptr: *mut WHEA_ERROR_SOURCE_DESCRIPTOR,
    block: Cell<Option<pool::PoolBox<DescriptorSlot>>>,
    packets: Cell<Option<PacketStorage>>,
    committed: Cell<bool>,
}

impl Drop for PendingSource {
    fn drop(&mut self) {
        if !self.committed.get() {
            let removed = SOURCES.lock().table.remove(self.id);
            drop(removed);
            drop(self.block.take());
            drop(self.packets.take());
        }
    }
}

/// Opaque caller context pointer passed from a WHEA registration export and
/// forwarded unchanged to the source's `Initialize` / `Uninitialize` routines.
#[derive(Clone, Copy)]
pub(super) struct DriverContext(pub(super) *mut c_void);

impl DriverContext {
    #[inline]
    fn as_ptr(self) -> *mut c_void {
        self.0
    }

    #[inline]
    fn expose(self) -> usize {
        self.0.expose_provenance()
    }
}

/// Add the source `descriptor` describes, whose routines are called with
/// `context`, and start it. `packets` are the report packets and their states
/// the kernel allocated for it, if any: the only ones removal frees, whatever
/// the descriptor names.
///
/// A source whose `Initialize` fails or raises an SEH exception is removed from
/// `SOURCES.table` and its descriptor/packet blocks are freed; its id stays
/// used.
fn add(
    descriptor: &WHEA_ERROR_SOURCE_DESCRIPTOR,
    context: DriverContext,
    packets: Option<PacketStorage>,
) -> NTSTATUS {
    let kind = descriptor.Type;
    if !crate::lib::hwerror::is_non_hest(kind) {
        return STATUS_NOT_SUPPORTED;
    }
    if kind > WHEA_ERR_SRC_TYPE_DEVICE_DRIVER {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(mut block) =
        pool::PoolBox::<DescriptorSlot>::try_new(TAG_SOURCE, DescriptorSlot::zeroed())
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let (dd_init, dd_uninit) = if kind == WHEA_ERR_SRC_TYPE_DEVICE_DRIVER {
        // SAFETY: `kind == WHEA_ERR_SRC_TYPE_DEVICE_DRIVER` selects `DeviceDriverDescriptor`.
        let cfg = unsafe { descriptor.Info.DeviceDriverDescriptor.Config };
        (cfg.Initialize, cfg.Uninitialize)
    } else {
        (DriverFn::NULL, DriverFn::NULL)
    };
    let id = match insert_source(
        kind,
        context.expose(),
        SourceMeta {
            descriptor: None,
            driver_uninit: dd_uninit,
            packets: None,
        },
    ) {
        Ok(id) => id,
        Err(st) => return st,
    };
    // Keep the source in `WHEA_ERR_SRC_STATE_STOPPED` until `Initialize`
    // succeeds so concurrent `WheaGetErrorSource` / `WheaRemoveErrorSource`
    // cannot observe or tear down a half-initialized source.
    let mut initial = *descriptor;
    initial.ErrorSourceId = id;
    initial.State = WHEA_ERR_SRC_STATE_STOPPED;
    let desc_ptr = block.as_mut_ptr().cast::<WHEA_ERROR_SOURCE_DESCRIPTOR>();
    // SAFETY: `block` is a freshly allocated `DESC_SIZE`-byte descriptor slot.
    unsafe { desc_ptr.write_unaligned(initial) };

    let routines = SOURCES.lock().configurations.routines(kind);
    let pending = PendingSource {
        id,
        desc_ptr,
        block: Cell::new(Some(block)),
        packets: Cell::new(packets),
        committed: Cell::new(false),
    };
    seh::drop_on_unwind(pending, |pending| {
        let status = if kind == WHEA_ERR_SRC_TYPE_DEVICE_DRIVER {
            if dd_init.is_some() {
                // SAFETY: device-driver `Initialize(Context, ErrorSourceId)` invoked
                // at `PASSIVE_LEVEL` with no locks held; `pending` cleans up on unwind.
                unsafe { dd_init.call((context.as_ptr(), id), &Guard::Nothing) }
                    .unwrap_or(STATUS_SUCCESS)
            } else {
                STATUS_SUCCESS
            }
        } else {
            if routines.correct.is_some() {
                let mut section_length = 0u32;
                // SAFETY: configured `Correct(Descriptor, SectionLength)` invoked
                // with no locks held; `pending` cleans up on unwind. Windows ignores
                // its return status and so does NK.
                let _ = unsafe {
                    routines
                        .correct
                        .call((pending.desc_ptr, &raw mut section_length), &Guard::Nothing)
                };
            }
            if routines.initialize.is_some() {
                // SAFETY: configured `Initialize(Phase=1, Descriptor, Context)`
                // invoked with no locks held; `pending` cleans up on unwind.
                unsafe {
                    routines
                        .initialize
                        .call((1, pending.desc_ptr, context.as_ptr()), &Guard::Nothing)
                }
                .unwrap_or(STATUS_SUCCESS)
            } else {
                STATUS_SUCCESS
            }
        };
        kprintln!("whea: error source {id} of type {kind} added: status {status:#x}");
        if nt_success(status)
            && let Some(owned_block) = pending.block.take()
        {
            let owned_packets = pending.packets.take();
            // SAFETY: descriptor is published forever (as on Windows, because
            // `WheaGetErrorSource` hands its raw address to drivers).
            let desc = Descriptor(unsafe { &*owned_block.into_raw() });
            pending.committed.set(true);
            let mut sources = SOURCES.lock();
            if let Some(entry) = sources.table.start(id) {
                entry.meta.descriptor = Some(desc);
                entry.meta.packets = owned_packets;
                desc.write_state(WHEA_ERR_SRC_STATE_STARTED);
            } else {
                drop(sources);
                drop(owned_packets);
            }
        }
        status
    })
}

/// Register a device driver as a source with a version 2
/// configuration: Windows' `WheaAddErrorSourceDeviceDriver`.
pub(super) fn add_device_driver(
    context: DriverContext,
    config: &WHEA_ERROR_SOURCE_CONFIGURATION_DEVICE_DRIVER,
    buffers: u32,
) -> NTSTATUS {
    let correct = DriverFn::some(correct_device_driver as WheaCorrectFn);
    let (mut descriptor, packets) =
        match crate::lib::hwerror::device_driver_descriptor(config, buffers, correct) {
            Ok(built) => built,
            Err(status) => return status,
        };
    let storage = if let Some(packets) = packets {
        let Some(bytes) = (packets.length as usize).checked_mul(packets.count as usize) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let Some(state_bytes) = PACKET_STATE.checked_mul(packets.count as usize) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let Ok(buffer) = PacketBuffer::try_alloc_zeroed(bytes) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let Ok(states) = PacketBuffer::try_alloc_zeroed(state_bytes) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        descriptor.Info.DeviceDriverDescriptor.PacketBuffer = buffer.as_mut_ptr();
        descriptor.Info.DeviceDriverDescriptor.PacketStateBuffer = states.as_mut_ptr();
        Some(PacketStorage {
            _buffer: buffer,
            _states: states,
        })
    } else {
        None
    };
    add(&descriptor, context, storage)
}

/// RAII teardown guard for [`remove_error_source`]: ensures that whether
/// `Uninitialize` returns normally or unwinds via SEH, the source transitions
/// to `WHEA_ERR_SRC_STATE_REMOVED`, is removed from `SOURCES.table`, `kept` is
/// incremented, and any kernel-allocated packet buffers are cleared and freed
/// strictly outside `SOURCES.lock()`.
#[must_use = "RemoveFinalize completes WHEA source teardown on drop"]
struct RemoveFinalize {
    id: u32,
    desc: Descriptor,
}

impl Drop for RemoveFinalize {
    fn drop(&mut self) {
        let removed = {
            let mut sources = SOURCES.lock();
            self.desc.write_state(WHEA_ERR_SRC_STATE_REMOVED);
            sources.kept += 1;
            sources.table.remove(self.id)
        };
        if let Some(source) = removed
            && let Some(packets) = source.meta.packets
        {
            self.desc.clear_packet_ptrs();
            drop(packets);
        }
        kprintln!("whea: error source {} removed", self.id);
    }
}

/// Mark the started source `id` for removal, wait for in-flight reports to
/// drain, call its `Uninitialize` (under `RemoveFinalize` + `seh::drop_on_unwind`),
/// and finalize teardown. Returns `true` if a started removable source was found.
pub(super) fn remove_error_source(id: u32) -> bool {
    let (kind, context, desc, driver_uninit) = {
        let mut sources = SOURCES.lock();
        let Some(source) = sources.table.begin_remove(id) else {
            return false;
        };
        let Some(desc) = source.meta.descriptor else {
            return false;
        };
        desc.write_state(WHEA_ERR_SRC_STATE_REMOVE_PENDING);
        (source.kind, source.context, desc, source.meta.driver_uninit)
    };
    while SOURCES.lock().table.retire(id) == Retire::Busy {
        // Windows' interval: 100 microseconds.
        wait::delay(-1000);
    }
    let uninit = if kind == WHEA_ERR_SRC_TYPE_DEVICE_DRIVER {
        driver_uninit
    } else {
        SOURCES.lock().configurations.routines(kind).uninitialize
    };
    let finalize = RemoveFinalize { id, desc };
    seh::drop_on_unwind(finalize, |_| {
        if uninit.is_some() {
            let ctx_ptr: *mut c_void = core::ptr::with_exposed_provenance_mut(context);
            // SAFETY: source's `Uninitialize(Context)` called once with no locks held;
            // `RemoveFinalize` completes teardown and frees packets even on SEH unwind.
            let _ = unsafe { uninit.call((ctx_ptr,), &Guard::Nothing) };
        }
    });
    true
}

/// The id of the last error record made. Windows starts from the
/// system time at boot; so does NK, at the first record.
// ATOMIC(stat): monotonic WHEA error record ID counter
static RECORD_ID: AtomicU64 = AtomicU64::new(0);

/// The id of the next error record.
pub(super) fn next_record_id() -> u64 {
    if RECORD_ID.load(Ordering::Relaxed) == 0 {
        RECORD_ID
            .compare_exchange(0, time::boot_time(), Ordering::Relaxed, Ordering::Relaxed)
            .ok();
    }
    RECORD_ID.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// RAII pin holding an active-call reference on a WHEA source so
/// `WheaRemoveErrorSource` cannot tear down its descriptor/packets concurrently.
#[must_use = "SourcePin releases the WHEA source active_calls count on drop"]
pub(super) struct SourcePin(u32);

impl Drop for SourcePin {
    fn drop(&mut self) {
        SOURCES.lock().table.leave(self.0);
    }
}

/// Validate and pin started device-driver source `id` before touching any
/// caller-supplied report buffers.
pub(super) fn prepare_device_driver_report(
    id: u32,
    data_length: u32,
    log_length: u32,
) -> Result<(Descriptor, WHEA_DEVICE_DRIVER_DESCRIPTOR, SourcePin), NTSTATUS> {
    let (kind, desc, pin) = {
        let mut sources = SOURCES.lock();
        let Some(source) = sources.table.enter_started(id) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let Some(desc) = source.meta.descriptor else {
            sources.table.leave(id);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        (source.kind, desc, SourcePin(id))
    };
    if kind != WHEA_ERR_SRC_TYPE_DEVICE_DRIVER {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    if log_length > crate::lib::hwerror::MAX_LOG_DATA {
        // Windows' routine copies the log data to nowhere then.
        bugcheck::stop(0x50, [0, 1, 0, 0]);
    }
    let driver = desc.read_driver();
    let max_raw = desc.read_max_raw();
    if !crate::lib::hwerror::device_driver_report_fits(&driver, max_raw, data_length, log_length) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok((desc, driver, pin))
}

/// Build the error record (when `<= DISPATCH_LEVEL`), log its summary, and
/// bugcheck `0x124` if `fatal` is `Some(context)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn finish_device_driver_report(
    id: u32,
    desc: Descriptor,
    driver: &WHEA_DEVICE_DRIVER_DESCRIPTOR,
    severity: u32,
    section_type: GUID,
    device_name: &[u8],
    data_view: &ForeignSlice<'_, u8>,
    fatal: Option<usize>,
) -> NTSTATUS {
    let record_id = next_record_id();
    // Above `DISPATCH_LEVEL` (e.g. DIRQL ISR / NMI), `Pool` (`DISPATCH_LEVEL`)
    // cannot be taken; skip record allocation and log the summary directly.
    let record = if irql::current() > irql::DISPATCH_LEVEL {
        None
    } else {
        let Some(built) = crate::lib::hwerror::device_driver_record(&Report {
            driver,
            severity,
            section_type,
            device_name,
            data: data_view,
            system_time: time::system_time(),
            record_id,
        }) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        Some(built)
    };
    let (size_val, size_unit) = match record.as_ref() {
        Some(r) => (r.len(), "bytes"),
        None => (data_view.len(), "data bytes"),
    };
    kprintln!(
        "whea: hardware error from source {id}: severity {severity}, record {record_id:#x} ({size_val} {size_unit}), section {:08x}-{:04x}-{:04x}, device {:?}",
        section_type.Data1,
        section_type.Data2,
        section_type.Data3,
        core::str::from_utf8(device_name).unwrap_or("?")
    );
    if let Some(context) = fatal {
        // WHEA_UNCORRECTABLE_ERROR, as Windows stops for a fatal device-driver
        // report: source type, record address (leaked when allocated, or 0 above
        // DISPATCH_LEVEL), source GUID address, driver context word.
        let record_addr = record.map_or(0, |r| r.leak().as_ptr().addr());
        bugcheck::stop(
            0x124,
            [
                WHEA_ERR_SRC_TYPE_DEVICE_DRIVER as usize,
                record_addr,
                desc.source_guid_addr(),
                context,
            ],
        );
    }
    STATUS_SUCCESS
}
