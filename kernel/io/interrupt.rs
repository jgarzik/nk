//! Connecting a driver to its device's interrupts:
//! [`IoConnectInterruptEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioconnectinterruptex)
//! and its undoing.
//!
//! A fully specified connection names a vector and IRQL: those of a
//! translated interrupt resource the driver was started with. The other
//! two kinds name only the device, and the kernel finds the device's
//! interrupts itself. It finds them here: the Plug and Play manager
//! tells this module which translated interrupts a physical device
//! object has ([`assign`]) when it gives the device its resources, and
//! takes them back ([`withdraw`]) when the device stops.
//!
//! NK's choices where Microsoft documents none:
//! - a line-based connection is to the device's first line; a device
//!   with no line gets `STATUS_NOT_FOUND`;
//! - a `SynchronizeIrql` of zero means the interrupt's own IRQL (for
//!   messages, the highest of them);
//! - `CONNECT_MESSAGE_BASED_PASSIVE` is not offered: an unsupported
//!   version is answered with `CONNECT_FULLY_SPECIFIED_GROUP` as the
//!   highest supported.

#![allow(non_snake_case)]

use crate::hal::interrupt::{self as routing, Polarity, Translated, Trigger};
use crate::kcore::kinterrupt::{self, Connection, Routine};
use crate::kcore::seh::DriverFn;
use crate::kcore::{Rank, SpinLock, irql};
use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::interrupt::*;
use nk_ntabi::interrupt::{INTERRUPT_CONNECTION_CONTROLLER_INPUT, INTERRUPT_VECTOR_DATA};
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::ke::{KIRQL, KSPIN_LOCK};
use nk_ntabi::pnp::DEVPROPKEY;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND,
    STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};
use nk_pnp::connection::{CONNECTION_DATA_CATEGORY, CONNECTION_DATA_NUMBER};

const TAG: u32 = u32::from_le_bytes(*b"IntM");

/// One translated interrupt of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Resource {
    pub translated: Translated,
    /// A message-signalled interrupt (`CM_RESOURCE_INTERRUPT_MESSAGE`):
    /// `translated` is then one message's vector.
    pub message: bool,
    /// Whether the device shares the interrupt with others
    /// (`CmResourceShareShared`).
    pub shared: bool,
}

/// The interrupts of each device that has been given any, by the
/// address of its physical device object.
static DEVICES: SpinLock<Vec<(usize, Vec<Resource>)>> = SpinLock::new(Rank::TableLeaf, Vec::new());

/// Record the translated interrupts of the device `device`, replacing
/// any recorded before. Called by the Plug and Play manager when it
/// gives a device its resources. `false` if there is no memory.
pub(crate) fn assign(device: *mut DEVICE_OBJECT, resources: &[Resource]) -> bool {
    let mut own = Vec::new();
    if own.try_reserve_exact(resources.len()).is_err() {
        return false;
    }
    own.extend_from_slice(resources);
    let mut devices = DEVICES.lock();
    devices.retain(|(d, _)| *d != device as usize);
    if devices.try_reserve(1).is_err() {
        return false;
    }
    devices.push((device as usize, own));
    true
}

/// Forget the interrupts of `device`: it has stopped.
pub(crate) fn withdraw(device: *mut DEVICE_OBJECT) {
    let mut devices = DEVICES.lock();
    devices.retain(|(d, _)| *d != device as usize);
    if devices.is_empty() {
        // Give the list's own storage back too.
        *devices = Vec::new();
    }
}

/// Return the translated message-signalled interrupt resources currently
/// assigned to `device` by the PnP manager.
#[cfg(feature = "selftest")]
pub(crate) fn device_messages(device: *mut DEVICE_OBJECT) -> Vec<Resource> {
    of(device, true)
}

/// The interrupts of `device` that are messages, or that are lines.
fn of(device: *mut DEVICE_OBJECT, messages: bool) -> Vec<Resource> {
    let devices = DEVICES.lock();
    devices
        .iter()
        .find(|(d, _)| *d == device as usize)
        .map(|(_, resources)| {
            resources
                .iter()
                .filter(|r| r.message == messages)
                .copied()
                .collect()
        })
        .unwrap_or_default()
}

/// Connect a line: the vector's own trigger and polarity.
///
/// # Safety
/// As [`kinterrupt::connect`].
#[allow(clippy::too_many_arguments, reason = "a connection is this many facts")]
unsafe fn connect_line(
    device: *mut DEVICE_OBJECT,
    vector: u32,
    irql: KIRQL,
    synchronize_irql: KIRQL,
    trigger: Option<Trigger>,
    share: bool,
    routine: DriverFn<KSERVICE_ROUTINE>,
    context: *mut c_void,
    lock: *mut KSPIN_LOCK,
    floating_save: u8,
) -> Result<*mut KINTERRUPT, NTSTATUS> {
    let info = routing::info(vector).ok_or(STATUS_INVALID_PARAMETER)?;
    if routine.is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let line = info.line;
    // A message is edge triggered; a line is as its resource says.
    let (trigger_of_vector, polarity) =
        line.map_or((Trigger::Edge, Polarity::High), |l| (l.trigger, l.polarity));
    // SAFETY: per the contract.
    unsafe {
        kinterrupt::connect(&Connection {
            vector,
            irql,
            synchronize_irql: if synchronize_irql == 0 {
                irql
            } else {
                synchronize_irql
            },
            trigger: trigger.unwrap_or(trigger_of_vector),
            polarity,
            share,
            routine: Routine::Line(routine),
            context,
            lock,
            floating_save: floating_save != 0,
            device,
        })
    }
}

/// Connect every message of a device and build its table.
///
/// # Safety
/// As [`kinterrupt::connect`].
unsafe fn connect_messages(
    parameters: *const IO_CONNECT_INTERRUPT_MESSAGE_BASED_PARAMETERS,
    messages: &[Resource],
) -> Result<*mut IO_INTERRUPT_MESSAGE_INFO, NTSTATUS> {
    // SAFETY: caller guarantees `parameters` points to readable message-based interrupt parameters.
    let params = unsafe { parameters.read_unaligned() };
    let routine = params.MessageServiceRoutine;
    if routine.is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let unified = messages
        .iter()
        .map(|m| m.translated.level)
        .max()
        .unwrap_or(0);
    let synchronize = match params.SynchronizeIrql {
        0 => unified,
        asked if asked >= unified => asked,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    if u32::try_from(messages.len()).is_err() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let size = core::mem::offset_of!(IO_INTERRUPT_MESSAGE_INFO, MessageInfo)
        + messages.len() * size_of::<IO_INTERRUPT_MESSAGE_INFO_ENTRY>();
    let table = pool::alloc_zeroed(size, TAG).cast::<IO_INTERRUPT_MESSAGE_INFO>();
    if table.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    // SAFETY: `table` is freshly allocated zeroed storage for `IO_INTERRUPT_MESSAGE_INFO`.
    unsafe { (*table).UnifiedIrql = synchronize };
    let entries = table
        .wrapping_byte_add(core::mem::offset_of!(
            IO_INTERRUPT_MESSAGE_INFO,
            MessageInfo
        ))
        .cast::<IO_INTERRUPT_MESSAGE_INFO_ENTRY>();
    for (index, resource) in messages.iter().enumerate() {
        let Translated {
            level,
            vector,
            affinity,
        } = resource.translated;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "index < messages.len() <= u32::MAX"
        )]
        let index_u32 = index as u32;
        let connected = match routing::message(vector) {
            Some(message) => {
                let conn = Connection {
                    vector,
                    irql: level,
                    synchronize_irql: synchronize,
                    trigger: Trigger::Edge,
                    polarity: Polarity::High,
                    share: resource.shared,
                    routine: Routine::Message(routine, index_u32),
                    context: params.ServiceContext,
                    lock: params.SpinLock,
                    floating_save: params.FloatingSave != 0,
                    device: params.PhysicalDeviceObject,
                };
                // SAFETY: caller guarantees `routine`, `ServiceContext`, `SpinLock`, and `PhysicalDeviceObject` satisfy `kinterrupt::connect`.
                unsafe { kinterrupt::connect(&conn) }.map(|interrupt| (interrupt, message))
            }
            None => Err(STATUS_INVALID_PARAMETER),
        };
        match connected {
            Ok((interrupt, message)) => {
                let entry_slot = entries.wrapping_add(index);
                let entry_val = IO_INTERRUPT_MESSAGE_INFO_ENTRY {
                    MessageAddress: message.address as i64,
                    TargetProcessorSet: crate::rt::usize_from_u64(affinity),
                    InterruptObject: interrupt,
                    MessageData: message.data,
                    Vector: vector,
                    Irql: level,
                    Mode: Trigger::Edge.mode(),
                    Polarity: Polarity::High.value(),
                };
                // SAFETY: `index < messages.len()` keeps `entry_slot` within the allocated `table`.
                unsafe { entry_slot.write(entry_val) };
                // SAFETY: `table` is uniquely owned by `connect_messages` until returned.
                unsafe { (*table).MessageCount = index_u32 + 1 };
            }
            Err(status) => {
                // SAFETY: `table` was allocated above with `MessageCount` connected entries.
                unsafe { disconnect_messages(table) };
                return Err(status);
            }
        }
    }
    Ok(table)
}

/// Disconnect every message of a table and free it.
///
/// # Safety
/// `table` came from [`connect_messages`].
unsafe fn disconnect_messages(table: *mut IO_INTERRUPT_MESSAGE_INFO) {
    // SAFETY: caller guarantees `table` came from `connect_messages`.
    let interrupts = unsafe { objects_of_table(table) };
    for interrupt in interrupts {
        // SAFETY: each `interrupt` was connected by `connect_messages` and not yet disconnected.
        unsafe { kinterrupt::disconnect(interrupt) };
    }
    // SAFETY: `table` was pool-allocated by `connect_messages` and all its interrupts are disconnected.
    if unsafe { pool::free(table.cast()) }.is_err() {
        crate::debug::bugcheck(format_args!(
            "IoDisconnectInterruptEx: {table:p} is not a message table"
        ));
    }
}

/// The interrupt objects of a message table.
///
/// # Safety
/// `table` is a live table from [`connect_messages`].
unsafe fn objects_of_table(table: *mut IO_INTERRUPT_MESSAGE_INFO) -> Vec<*mut KINTERRUPT> {
    let entries = table
        .wrapping_byte_add(core::mem::offset_of!(
            IO_INTERRUPT_MESSAGE_INFO,
            MessageInfo
        ))
        .cast::<IO_INTERRUPT_MESSAGE_INFO_ENTRY>();
    // SAFETY: caller guarantees `table` is a live message table from `connect_messages`.
    let count = unsafe { (*table).MessageCount } as usize;
    (0..count)
        .map(|i| {
            let slot = entries
                .wrapping_add(i)
                .wrapping_byte_add(core::mem::offset_of!(
                    IO_INTERRUPT_MESSAGE_INFO_ENTRY,
                    InterruptObject
                ))
                .cast::<*mut KINTERRUPT>();
            // SAFETY: `i < count` keeps `slot` within the initialized entries of `table`.
            unsafe { slot.read() }
        })
        .collect()
}

/// The first line in the interrupt connection data a driver stored on
/// the device (`INTERRUPT_CONNECTION_DATA_PKEY`, which is where
/// Windows' line-based connection looks): its vector and IRQL.
///
/// # Safety
/// `device` is readable for two bytes, and a live physical device
/// object if those are a device object's type.
unsafe fn stated_line(device: *mut DEVICE_OBJECT) -> Option<(u32, KIRQL)> {
    let type_slot = device
        .wrapping_byte_add(core::mem::offset_of!(DEVICE_OBJECT, Type))
        .cast::<i16>();
    // SAFETY: caller guarantees `device` is readable for at least two bytes.
    let dev_type = unsafe { type_slot.read_unaligned() };
    if dev_type != nk_ntabi::io::IO_TYPE_DEVICE {
        return None;
    }
    const HEADER: usize = 8;
    const ENTRIES: usize = 4;
    let key = DEVPROPKEY {
        fmtid: CONNECTION_DATA_CATEGORY,
        pid: CONNECTION_DATA_NUMBER,
    };
    let max_len = HEADER + ENTRIES * size_of::<INTERRUPT_VECTOR_DATA>();
    // SAFETY: per the contract; `device` was verified to be a `DEVICE_OBJECT` above.
    let dev = unsafe { super::device::DevPtr::from_raw(device) };
    let Ok((_, value)) = crate::pnp::export::read_device_property_data(&dev, &key) else {
        return None;
    };
    if value.len() > max_len {
        return None;
    }
    stated_line_in(&value)
}

/// The first line an interrupt connection data value names that is
/// placed now: its vector and IRQL. A value left from before the
/// device's interrupts were withdrawn names a vector no line has any
/// more, and states nothing.
pub(crate) fn stated_line_in(data: &[u8]) -> Option<(u32, KIRQL)> {
    const HEADER: usize = 8;
    let count = u32::from_le_bytes(*data.first_chunk::<4>()?) as usize;
    let entries = data
        .get(HEADER..)?
        .as_chunks::<{ size_of::<INTERRUPT_VECTOR_DATA>() }>()
        .0
        .iter()
        .take(count);
    for entry in entries {
        // SAFETY: a chunk of the structure's size, of plain integers.
        let entry = unsafe {
            entry
                .as_ptr()
                .cast::<INTERRUPT_VECTOR_DATA>()
                .read_unaligned()
        };
        let placed = routing::info(entry.Vector)
            .is_some_and(|info| info.line.is_some() && info.level == entry.Irql);
        if entry.Type == INTERRUPT_CONNECTION_CONTROLLER_INPUT && placed {
            return Some((entry.Vector, entry.Irql));
        }
    }
    None
}

/// Connect the device's first line for a line-based connection.
///
/// # Safety
/// As [`kinterrupt::connect`].
unsafe fn connect_first_line(
    device: *mut DEVICE_OBJECT,
    routine: DriverFn<KSERVICE_ROUTINE>,
    context: *mut c_void,
    lock: *mut KSPIN_LOCK,
    synchronize_irql: KIRQL,
    floating_save: u8,
) -> Result<*mut KINTERRUPT, NTSTATUS> {
    let (vector, level, shared) = match of(device, false).first() {
        // Where the line is now: the interrupt arbiter may have moved
        // it since it was translated (`hal::interrupt::assign_line`).
        Some(line) => {
            let (vector, level) = routing::placed(line.translated.vector).map_or(
                (line.translated.vector, line.translated.level),
                |(vector, info)| (vector, info.level),
            );
            (vector, level, line.shared)
        }
        // A device given no line as a resource may still have one its
        // driver stated: `acpi.sys` connects its system control
        // interrupt so.
        None => {
            // SAFETY: per the contract, the device is live.
            let (vector, level) = unsafe { stated_line(device) }.ok_or(STATUS_NOT_FOUND)?;
            (vector, level, true)
        }
    };
    // SAFETY: per the contract.
    unsafe {
        connect_line(
            device,
            vector,
            level,
            synchronize_irql,
            None,
            shared,
            routine,
            context,
            lock,
            floating_save,
        )
    }
}

/// [`IoConnectInterrupt`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioconnectinterrupt):
/// legacy WDM interrupt connection for a fully specified translated vector.
///
/// # Safety
/// `interrupt_object` is writable; `service_routine`, `service_context` and
/// optional `spin_lock` remain valid until [`IoDisconnectInterrupt`].
#[allow(clippy::too_many_arguments, reason = "Windows WDM ABI")]
pub(crate) unsafe extern "C" fn IoConnectInterrupt(
    interrupt_object: *mut *mut KINTERRUPT,
    service_routine: Option<KSERVICE_ROUTINE>,
    service_context: *mut c_void,
    spin_lock: *mut KSPIN_LOCK,
    vector: u32,
    irql: KIRQL,
    synchronize_irql: KIRQL,
    interrupt_mode: u32,
    share_vector: u8,
    processor_enable_mask: usize,
    floating_save: u8,
) -> NTSTATUS {
    irql::expect_passive("IoConnectInterrupt");
    let Some(trigger) = Trigger::from_mode(interrupt_mode) else {
        return STATUS_INVALID_PARAMETER;
    };
    if interrupt_object.is_null() || processor_enable_mask == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    match unsafe {
        connect_line(
            core::ptr::null_mut(),
            vector,
            irql,
            synchronize_irql,
            Some(trigger),
            share_vector != 0,
            DriverFn::new(service_routine),
            service_context,
            spin_lock,
            floating_save,
        )
    } {
        Ok(interrupt) => {
            // SAFETY: checked non-null; per the contract.
            unsafe { interrupt_object.write(interrupt) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// [`IoDisconnectInterrupt`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iodisconnectinterrupt):
/// disconnect an interrupt object created by [`IoConnectInterrupt`].
///
/// # Safety
/// `interrupt_object` came from `IoConnectInterrupt` and has not yet been
/// disconnected.
pub(crate) unsafe extern "C" fn IoDisconnectInterrupt(interrupt_object: *mut KINTERRUPT) {
    irql::expect_passive("IoDisconnectInterrupt");
    // SAFETY: per the contract.
    unsafe { kinterrupt::disconnect(interrupt_object) };
}

/// `IoConnectInterruptEx`: connect service routines to a device's
/// interrupts. At `PASSIVE_LEVEL`.
///
/// # Safety
/// `parameters` points to the caller's
/// `IO_CONNECT_INTERRUPT_PARAMETERS`, whose pointers are valid.
pub(crate) unsafe extern "C" fn IoConnectInterruptEx(
    parameters: *mut IO_CONNECT_INTERRUPT_PARAMETERS,
) -> NTSTATUS {
    irql::expect_passive("IoConnectInterruptEx");
    let union = parameters.wrapping_byte_add(IO_CONNECT_INTERRUPT_PARAMETERS::UNION);
    // SAFETY: caller guarantees `parameters` points to a readable `IO_CONNECT_INTERRUPT_PARAMETERS`.
    let version = unsafe { (*parameters).Version };
    let result = match version {
        version @ (CONNECT_FULLY_SPECIFIED | CONNECT_FULLY_SPECIFIED_GROUP) => {
            let p_ptr = union.cast::<IO_CONNECT_INTERRUPT_FULLY_SPECIFIED_PARAMETERS>();
            // SAFETY: `Version` selects the `FullySpecified` union member of `parameters`.
            let p = unsafe { p_ptr.read_unaligned() };
            let group_ok = version == CONNECT_FULLY_SPECIFIED || p.Group == 0;
            let trigger = Trigger::from_mode(p.InterruptMode);
            if p.ProcessorEnableMask == 0 || !group_ok || trigger.is_none() {
                Err(STATUS_INVALID_PARAMETER)
            } else {
                // SAFETY: caller guarantees the parameters in `p` are valid for `connect_line`.
                let connected = unsafe {
                    connect_line(
                        p.PhysicalDeviceObject,
                        p.Vector,
                        p.Irql,
                        p.SynchronizeIrql,
                        trigger,
                        p.ShareVector != 0,
                        p.ServiceRoutine,
                        p.ServiceContext,
                        p.SpinLock,
                        p.FloatingSave,
                    )
                };
                connected.map(|interrupt| {
                    // SAFETY: caller guarantees `p.InterruptObject` is writable.
                    unsafe { p.InterruptObject.write(interrupt) };
                })
            }
        }
        CONNECT_LINE_BASED => {
            let p_ptr = union.cast::<IO_CONNECT_INTERRUPT_LINE_BASED_PARAMETERS>();
            // SAFETY: `Version` selects the `LineBased` union member of `parameters`.
            let p = unsafe { p_ptr.read_unaligned() };
            // SAFETY: caller guarantees the parameters in `p` are valid for `connect_first_line`.
            let connected = unsafe {
                connect_first_line(
                    p.PhysicalDeviceObject,
                    p.ServiceRoutine,
                    p.ServiceContext,
                    p.SpinLock,
                    p.SynchronizeIrql,
                    p.FloatingSave,
                )
            };
            connected.map(|interrupt| {
                // SAFETY: caller guarantees `p.InterruptObject` is writable.
                unsafe { p.InterruptObject.write(interrupt) };
            })
        }
        CONNECT_MESSAGE_BASED => {
            let p_ptr = union.cast::<IO_CONNECT_INTERRUPT_MESSAGE_BASED_PARAMETERS>();
            // SAFETY: `Version` selects the `MessageBased` union member of `parameters`.
            let p = unsafe { p_ptr.read_unaligned() };
            let messages = of(p.PhysicalDeviceObject, true);
            if messages.is_empty() {
                // No messages: the device's line, with the routine
                // given for that case, and the caller is told.
                // SAFETY: caller guarantees the parameters in `p` are valid for `connect_first_line`.
                let connected = unsafe {
                    connect_first_line(
                        p.PhysicalDeviceObject,
                        p.FallBackServiceRoutine,
                        p.ServiceContext,
                        p.SpinLock,
                        p.SynchronizeIrql,
                        p.FloatingSave,
                    )
                };
                connected.map(|interrupt| {
                    // SAFETY: caller guarantees `p.ConnectionContext` is writable.
                    unsafe { p.ConnectionContext.write(interrupt.cast()) };
                    // SAFETY: caller guarantees `parameters` is writable.
                    unsafe { (*parameters).Version = CONNECT_LINE_BASED };
                })
            } else {
                // SAFETY: `p_ptr` points to the active `MessageBased` union member of `parameters`.
                let connected = unsafe { connect_messages(p_ptr, &messages) };
                connected.map(|table| {
                    // SAFETY: caller guarantees `p.ConnectionContext` is writable.
                    unsafe { p.ConnectionContext.write(table.cast()) };
                })
            }
        }
        _ => {
            // SAFETY: caller guarantees `parameters` is writable.
            unsafe { (*parameters).Version = CONNECT_FULLY_SPECIFIED_GROUP };
            Err(STATUS_NOT_SUPPORTED)
        }
    };
    match result {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// The interrupt objects a connection context names, by the version it
/// was connected as, and the message table if it is one.
///
/// # Safety
/// `parameters` points to parameters naming a live connection.
unsafe fn connection(
    parameters: *const IO_DISCONNECT_INTERRUPT_PARAMETERS,
) -> Option<(Vec<*mut KINTERRUPT>, Option<*mut IO_INTERRUPT_MESSAGE_INFO>)> {
    // SAFETY: caller guarantees `parameters` points to a readable `IO_DISCONNECT_INTERRUPT_PARAMETERS`.
    let params = unsafe { parameters.read_unaligned() };
    let context = params.ConnectionContext;
    match params.Version {
        CONNECT_FULLY_SPECIFIED | CONNECT_FULLY_SPECIFIED_GROUP | CONNECT_LINE_BASED => {
            Some((alloc::vec![context.cast()], None))
        }
        CONNECT_MESSAGE_BASED => {
            // SAFETY: `Version == CONNECT_MESSAGE_BASED` guarantees `context` came from `connect_messages`.
            let objects = unsafe { objects_of_table(context.cast()) };
            Some((objects, Some(context.cast())))
        }
        _ => None,
    }
}

/// [`IoDisconnectInterruptEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iodisconnectinterruptex):
/// disconnect what `IoConnectInterruptEx` connected, named by the
/// version it reported and the context it returned. When this returns,
/// no service routine of the connection is running or will run.
///
/// # Safety
/// `parameters` names a live connection, not used afterwards.
pub(crate) unsafe extern "C" fn IoDisconnectInterruptEx(
    parameters: *mut IO_DISCONNECT_INTERRUPT_PARAMETERS,
) {
    irql::expect_passive("IoDisconnectInterruptEx");
    // SAFETY: caller guarantees `parameters` names a live interrupt connection.
    match unsafe { connection(parameters) } {
        // SAFETY: `table` came from `connect_messages` and is not used afterwards.
        Some((_, Some(table))) => unsafe { disconnect_messages(table) },
        Some((objects, None)) => {
            for interrupt in objects {
                // SAFETY: each `interrupt` belongs to this connection and is not used afterwards.
                unsafe { kinterrupt::disconnect(interrupt) };
            }
        }
        None => {
            // SAFETY: `parameters` points to readable `IO_DISCONNECT_INTERRUPT_PARAMETERS`.
            let version = unsafe { (*parameters).Version };
            crate::debug::bugcheck(format_args!(
                "IoDisconnectInterruptEx: version {version} names no connection"
            ));
        }
    }
}

/// [`IoReportInterruptInactive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreportinterruptinactive):
/// the connection's service routines are not to be called until it is
/// reported active again. The interrupt objects stay; a vector left
/// with no active object is held back at its controller.
///
/// # Safety
/// `parameters` names a live connection.
pub(crate) unsafe extern "C" fn IoReportInterruptInactive(
    parameters: *mut IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS,
) {
    // SAFETY: caller guarantees `parameters` names a live interrupt connection.
    if let Some((objects, _)) = unsafe { connection(parameters) } {
        for interrupt in objects {
            // SAFETY: each `interrupt` belongs to the live connection.
            unsafe { kinterrupt::deactivate(interrupt) };
        }
    }
}

/// [`IoReportInterruptActive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreportinterruptactive):
/// undo `IoReportInterruptInactive`.
///
/// # Safety
/// `parameters` names a live connection.
pub(crate) unsafe extern "C" fn IoReportInterruptActive(
    parameters: *mut IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS,
) {
    // SAFETY: caller guarantees `parameters` names a live interrupt connection.
    if let Some((objects, _)) = unsafe { connection(parameters) } {
        for interrupt in objects {
            // An object that was sharing its vector shares it still.
            // SAFETY: each `interrupt` belongs to the live connection.
            let _ = unsafe { kinterrupt::activate(interrupt) };
        }
    }
}
