//! Hardware errors (WHEA): the sources of them that drivers register.
//!
//! A source is a descriptor in a pool block of its own (`Descriptor`), which
//! drivers are handed and may read, and an entry in `SOURCES.table`, which is
//! NK's and says what state the source is really in. An error a source reports
//! becomes an error record, whose summary goes to the boot log; a fatal one
//! stops the system. The rules and the numbers are `nk_hwerror`'s;
//! `doc/design/system.md` ("Hardware errors") says what NK does.

#![allow(non_snake_case)]

use crate::foreign::ForeignSlice;
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
use crate::kcore::{Rank, SpinLock, bugcheck, irql, time, wait};
use crate::memory::pool;
use crate::object::object::Opaque;
use alloc::vec::Vec;
use core::cell::{Cell, UnsafeCell};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_hwerror::{Configurations, InsertError, Packet, Report, Retire, Routines, Source, Table};
use nk_ntabi::ex::GUID;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    STATUS_SUCCESS, nt_success,
};
use nk_ntabi::whea::{
    WHEA_DEVICE_DRIVER_DESCRIPTOR, WHEA_ERR_SEV_FATAL, WHEA_ERR_SRC_STATE_REMOVE_PENDING,
    WHEA_ERR_SRC_STATE_REMOVED, WHEA_ERR_SRC_STATE_STARTED, WHEA_ERR_SRC_STATE_STOPPED,
    WHEA_ERR_SRC_TYPE_DEVICE_DRIVER, WHEA_ERROR_PACKET_V2, WHEA_ERROR_RECORD_HEADER,
    WHEA_ERROR_SOURCE_CONFIGURATION, WHEA_ERROR_SOURCE_CONFIGURATION_DEVICE_DRIVER,
    WHEA_ERROR_SOURCE_CONFIGURATION_DEVICE_DRIVER_V1, WHEA_ERROR_SOURCE_DESCRIPTOR,
    WHEA_EVENT_LOG_ENTRY_HEADER, WheaCorrectFn, WheaUninitFn,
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
struct Descriptor(&'static DescriptorSlot);

impl Descriptor {
    #[inline]
    fn as_ptr(self) -> *mut WHEA_ERROR_SOURCE_DESCRIPTOR {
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
struct SourceMeta {
    /// Published descriptor (`None` while `Stopped`, `Some` once `Started`).
    descriptor: Option<Descriptor>,
    /// Private copy of a device-driver source's `Uninitialize` callback so
    /// removal never reads it back from driver-writable descriptor memory.
    driver_uninit: DriverFn<WheaUninitFn>,
    /// Kernel-owned packet/state buffers, dropped strictly outside `SOURCES`.
    packets: Option<PacketStorage>,
}

/// The sources, the descriptors of removed ones, and the routines
/// configured for each kind of source.
struct Sources {
    table: Table<SourceMeta>,
    configurations: Configurations,
    /// Descriptors of sources since removed. They stay allocated, as on
    /// Windows: `WheaGetErrorSource` gave their addresses out.
    kept: usize,
}

static SOURCES: SpinLock<Sources> = SpinLock::new(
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
    unsafe { section_length.write_unaligned(nk_hwerror::device_driver_section_length(raw)) };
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
struct DriverContext(*mut c_void);

impl DriverContext {
    #[inline]
    fn new(ptr: *mut c_void) -> Self {
        Self(ptr)
    }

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
    if !nk_hwerror::is_non_hest(kind) {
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
fn add_device_driver(
    context: DriverContext,
    config: &WHEA_ERROR_SOURCE_CONFIGURATION_DEVICE_DRIVER,
    buffers: u32,
) -> NTSTATUS {
    let correct = DriverFn::some(correct_device_driver as WheaCorrectFn);
    let (mut descriptor, packets) =
        match nk_hwerror::device_driver_descriptor(config, buffers, correct) {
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

/// [`WheaAddErrorSourceDeviceDriverV1`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaadderrorsourcedevicedriverv1):
/// register the calling driver as a source of hardware errors, with
/// `num_buffers` reports of at most `max_data_length` bytes
/// preallocated. The driver's `Initialize` is called with the source's
/// id before this returns, and its status is this routine's.
///
/// | Refusal | Status |
/// | --- | --- |
/// | a null configuration, missing callback, or overflowing size | `STATUS_INVALID_PARAMETER` |
/// | a configuration whose version is not 1 | `STATUS_INVALID_PARAMETER_2` |
/// | no memory | `STATUS_INSUFFICIENT_RESOURCES` |
///
/// # Safety
/// `config` is null or points to a readable version 1 configuration.
pub(crate) unsafe extern "C" fn WheaAddErrorSourceDeviceDriverV1(
    context: *mut c_void,
    config: *const WHEA_ERROR_SOURCE_CONFIGURATION_DEVICE_DRIVER_V1,
    num_buffers: u32,
    max_data_length: u32,
) -> NTSTATUS {
    if config.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `config` is non-null and readable per caller contract; copy by value.
    let v1 = unsafe { config.read_unaligned() };
    match nk_hwerror::v2_of_v1(&v1, max_data_length) {
        Ok(v2) => add_device_driver(DriverContext::new(context), &v2, num_buffers),
        Err(status) => status,
    }
}

/// [`WheaGetErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheageterrorsource):
/// the descriptor of the started source `id`, or null.
pub(crate) extern "C" fn WheaGetErrorSource(id: u32) -> *mut WHEA_ERROR_SOURCE_DESCRIPTOR {
    let sources = SOURCES.lock();
    sources
        .table
        .started(id)
        .and_then(|source| source.meta.descriptor)
        .map_or(core::ptr::null_mut(), Descriptor::as_ptr)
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
fn remove_error_source(id: u32) -> bool {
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

/// [`WheaRemoveErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-whearemoveerrorsource):
/// mark the source for removal, wait for every in-flight report to finish, run
/// its `Uninitialize`, and leave it removed.
pub(crate) extern "C" fn WheaRemoveErrorSource(id: u32) {
    let _ = remove_error_source(id);
}

/// [`WheaRemoveErrorSourceDeviceDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-whearemoveerrorsourcedevicedriver):
/// remove a device-driver hardware error source registered with
/// `WheaAddErrorSourceDeviceDriver*` (`scmbus.sys`).
pub(crate) extern "C" fn WheaRemoveErrorSourceDeviceDriver(error_source_id: u32) -> NTSTATUS {
    if remove_error_source(error_source_id) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// [`WheaAddErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaadderrorsource):
/// add the source `descriptor` describes and start it: its kind's
/// `Correct` and `Initialize` are called, where the kind is configured
/// with them, and the status of `Initialize` is this routine's.
///
/// | Refusal | Status |
/// | --- | --- |
/// | a kind the firmware's tables describe (machine check, NMI, boot and the like) | `STATUS_NOT_SUPPORTED` |
/// | a null descriptor or kind past the device driver's | `STATUS_INVALID_PARAMETER` |
/// | no memory | `STATUS_INSUFFICIENT_RESOURCES` |
///
/// # Safety
/// `descriptor` is null or points to a readable descriptor.
pub(crate) unsafe extern "C" fn WheaAddErrorSource(
    descriptor: *const WHEA_ERROR_SOURCE_DESCRIPTOR,
    context: *mut c_void,
) -> NTSTATUS {
    if descriptor.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `descriptor` is non-null and readable per caller contract; copy by value.
    let descriptor = unsafe { descriptor.read_unaligned() };
    // The descriptor's packets, if it names any, are the caller's.
    add(&descriptor, DriverContext::new(context), None)
}

/// [`WheaConfigureErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaconfigureerrorsource):
/// give the routines of sources of one kind. NK calls `Correct`,
/// `Initialize` and `Uninitialize`; fatal packets from `WheaReportHwError`
/// bugcheck `0x124`, while non-fatal packets are logged and acknowledged.
///
/// | Refusal | Status |
/// | --- | --- |
/// | a null configuration or kind past the device driver's | `STATUS_INVALID_PARAMETER` |
/// | a kind configured already | `STATUS_UNSUCCESSFUL` |
///
/// # Safety
/// `configuration` is null or points to a readable configuration.
pub(crate) unsafe extern "C" fn WheaConfigureErrorSource(
    kind: u32,
    configuration: *const WHEA_ERROR_SOURCE_CONFIGURATION,
) -> NTSTATUS {
    if configuration.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `configuration` is non-null and readable per caller contract; copy by value.
    let given = unsafe { configuration.read_unaligned() };
    let routines = Routines {
        correct: given.Correct,
        initialize: given.Initialize,
        uninitialize: given.Uninitialize,
    };
    SOURCES.lock().configurations.configure(kind, routines)
}

/// [`WheaUnconfigureErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaunconfigureerrorsource):
/// forget the routines of sources of one kind. As Windows' routine
/// does, it answers `STATUS_UNSUCCESSFUL` when it has done so, and
/// `STATUS_INVALID_PARAMETER` for a kind past the device driver's.
pub(crate) extern "C" fn WheaUnconfigureErrorSource(kind: u32) -> NTSTATUS {
    SOURCES.lock().configurations.unconfigure(kind)
}

/// The id of the last error record made. Windows starts from the
/// system time at boot; so does NK, at the first record.
// ATOMIC(stat): monotonic WHEA error record ID counter
static RECORD_ID: AtomicU64 = AtomicU64::new(0);

/// The id of the next error record.
fn next_record_id() -> u64 {
    if RECORD_ID.load(Ordering::Relaxed) == 0 {
        RECORD_ID
            .compare_exchange(0, time::boot_time(), Ordering::Relaxed, Ordering::Relaxed)
            .ok();
    }
    RECORD_ID.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// [`WheaInitializeRecordHeader`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheainitializerecordheader):
/// write the header of a new error record: no section yet,
/// informational, made now, with the next record id.
///
/// # Safety
/// `header` is null or points to writable room for a record header.
pub(crate) unsafe extern "C" fn WheaInitializeRecordHeader(
    header: *mut WHEA_ERROR_RECORD_HEADER,
) -> NTSTATUS {
    if header.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let fresh = nk_hwerror::record_header(time::system_time(), next_record_id());
    // SAFETY: `header` is non-null and writable per caller contract.
    unsafe { header.write_unaligned(fresh) };
    STATUS_SUCCESS
}

/// [`WheaLogInternalEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-whealoginternalevent):
/// log an event of the error machinery itself. Windows writes it to
/// its event log; NK's log is the boot log, where the entry's summary
/// goes.
///
/// # Safety
/// `entry` is null or points to a readable event log entry header.
pub(crate) unsafe extern "C" fn WheaLogInternalEvent(entry: *const WHEA_EVENT_LOG_ENTRY_HEADER) {
    if entry.is_null() {
        return;
    }
    // SAFETY: `entry` is non-null and readable per caller contract; copy the header alone.
    let event = unsafe { entry.read_unaligned() };
    let (id, kind, owner, payload) = (event.Id, event.Type, event.Owner, event.PayloadLength);
    let owner = owner.to_le_bytes();
    kprintln!(
        "whea: event {id:#x} of type {kind} from {}: {payload} bytes of payload",
        core::str::from_utf8(&owner).unwrap_or("?")
    );
}

/// RAII pin holding an active-call reference on a WHEA source so
/// `WheaRemoveErrorSource` cannot tear down its descriptor/packets concurrently.
#[must_use = "SourcePin releases the WHEA source active_calls count on drop"]
struct SourcePin(u32);

impl Drop for SourcePin {
    fn drop(&mut self) {
        SOURCES.lock().table.leave(self.0);
    }
}

/// Validate and pin started device-driver source `id` before touching any
/// caller-supplied report buffers.
fn prepare_device_driver_report(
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
    if log_length > nk_hwerror::MAX_LOG_DATA {
        // Windows' routine copies the log data to nowhere then.
        bugcheck::stop(0x50, [0, 1, 0, 0]);
    }
    let driver = desc.read_driver();
    let max_raw = desc.read_max_raw();
    if !nk_hwerror::device_driver_report_fits(&driver, max_raw, data_length, log_length) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok((desc, driver, pin))
}

/// Build the error record (when `<= DISPATCH_LEVEL`), log its summary, and
/// bugcheck `0x124` if `fatal` is `Some(context)`.
#[allow(clippy::too_many_arguments)]
fn finish_device_driver_report(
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
        let Some(built) = nk_hwerror::device_driver_record(&Report {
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

/// `WheaReportHwErrorDeviceDriverEx` (the
/// [`WheaReportHwErrorDeviceDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheareporthwerrordevicedriver)
/// of later headers, with log data): report an error of the device
/// driver source `id`. The record is made (`nk_hwerror`) and its summary
/// logged; the log data is not kept.
///
/// | Refusal | Status |
/// | --- | --- |
/// | no such started source; more data than the source registered for; no memory | `STATUS_INSUFFICIENT_RESOURCES` |
/// | null `section_type` or invalid `data` buffer | `STATUS_INVALID_PARAMETER` |
///
/// More than 0x24 bytes of log data stop the system, as the page fault
/// in Windows' routine does.
///
/// # Safety
/// `data` is readable for `data_length` bytes, `section_type` points to
/// a GUID, and `device_name` is null or NUL-terminated.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn WheaReportHwErrorDeviceDriverEx(
    id: u32,
    _device: *const nk_ntabi::io::DEVICE_OBJECT,
    data: *const u8,
    data_length: u32,
    _log_data: *const u8,
    log_length: u32,
    section_type: *const GUID,
    _reserved: usize,
    severity: u32,
    device_name: *const u8,
) -> NTSTATUS {
    let (desc, driver, _pin) = match prepare_device_driver_report(id, data_length, log_length) {
        Ok(prepared) => prepared,
        Err(st) => return st,
    };
    if section_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller supplied `data` readable for `data_length` bytes.
    let Some(data_view) = (unsafe { ForeignSlice::from_raw(data, data_length as usize) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `section_type` is non-null and readable per caller contract.
    let section_guid = unsafe { section_type.read_unaligned() };
    let mut name = [0u8; 19];
    let mut name_len = 0;
    if !device_name.is_null() {
        // SAFETY: `device_name` is a NUL-terminated C string per caller contract.
        for c in unsafe { crate::rtl::print::characters(device_name) }.take(name.len()) {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "characters() widens bytes from `*const u8` into `u16`, so each value is <= 0xFF"
            )]
            {
                name[name_len] = c as u8;
            }
            name_len += 1;
        }
    }
    finish_device_driver_report(
        id,
        desc,
        &driver,
        severity,
        section_guid,
        &name[..name_len],
        &data_view,
        None,
    )
}

/// `WheaReportFatalHwErrorDeviceDriverEx` (undocumented): report a
/// fatal error of the device driver source `id`. The record is made
/// and its summary logged, and the system stops with
/// `WHEA_UNCORRECTABLE_ERROR` (0x124): parameter 1 the source's type
/// (16), 2 the record, 3 the source's GUID, 4 `context`. It returns
/// only with one of the refusals of `WheaReportHwErrorDeviceDriverEx`.
///
/// # Safety
/// As `WheaReportHwErrorDeviceDriverEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn WheaReportFatalHwErrorDeviceDriverEx(
    id: u32,
    _device: *const nk_ntabi::io::DEVICE_OBJECT,
    data: *const u8,
    data_length: u32,
    _log_data: *const u8,
    log_length: u32,
    section_type: *const GUID,
    _reserved: usize,
    device_name: *const u8,
    _reserved2: usize,
    context: usize,
) -> NTSTATUS {
    let (desc, driver, _pin) = match prepare_device_driver_report(id, data_length, log_length) {
        Ok(prepared) => prepared,
        Err(st) => return st,
    };
    if section_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller supplied `data` readable for `data_length` bytes.
    let Some(data_view) = (unsafe { ForeignSlice::from_raw(data, data_length as usize) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `section_type` is non-null and readable per caller contract.
    let section_guid = unsafe { section_type.read_unaligned() };
    let mut name = [0u8; 19];
    let mut name_len = 0;
    if !device_name.is_null() {
        // SAFETY: `device_name` is a NUL-terminated C string per caller contract.
        for c in unsafe { crate::rtl::print::characters(device_name) }.take(name.len()) {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "characters() widens bytes from `*const u8` into `u16`, so each value is <= 0xFF"
            )]
            {
                name[name_len] = c as u8;
            }
            name_len += 1;
        }
    }
    finish_device_driver_report(
        id,
        desc,
        &driver,
        WHEA_ERR_SEV_FATAL,
        section_guid,
        &name[..name_len],
        &data_view,
        Some(context),
    )
}

/// [`WheaReportHwError`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheareporthwerror):
/// handle a hardware error packet. Fatal packets from a started source bugcheck
/// with `WHEA_UNCORRECTABLE_ERROR` (`0x124`); corrected, recoverable, and
/// informational packets are logged and acknowledged with `STATUS_SUCCESS`
/// instead of crashing the machine.
///
/// # Safety
/// `packet` is null or points to a readable error packet header.
pub(crate) unsafe extern "C" fn WheaReportHwError(packet: *const WHEA_ERROR_PACKET_V2) -> NTSTATUS {
    if packet.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `packet` is non-null and readable per caller contract; copy the head alone.
    let head = unsafe { packet.read_unaligned() };
    let (id, kind) = (head.ErrorSourceId, head.ErrorSourceType);
    let found_kind = SOURCES.lock().table.started(id).map(|s| s.kind);
    match nk_hwerror::packet(head.ErrorSeverity, head.Flags, found_kind.is_some()) {
        Packet::Status(status) => status,
        Packet::NoSourceStop => bugcheck::stop(
            0x122,
            [
                9,
                crate::rt::usize_from_u64(i64::from(kind.cast_signed()).cast_unsigned()),
                id as usize,
                0,
            ],
        ),
        Packet::Record { severity } => {
            let src_kind = found_kind.unwrap_or(kind);
            if severity == WHEA_ERR_SEV_FATAL {
                bugcheck::stop(0x124, [src_kind as usize, id as usize, 0, 0]);
            }
            kprintln!(
                "whea: non-fatal hardware error recorded (source={id} type={src_kind} severity={severity})"
            );
            STATUS_SUCCESS
        }
    }
}
