//! WDK driver DDI exports extracted from `kernel/io/interrupt.rs`.

#![allow(non_snake_case)]

use super::super::interrupt::*;
use crate::hal::interrupt::Trigger;
use crate::kcore::irql;
use crate::kcore::kinterrupt::{self};
use crate::kcore::seh::DriverFn;
use core::ffi::c_void;
use nk_ntabi::interrupt::*;
use nk_ntabi::ke::{KIRQL, KSPIN_LOCK};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS};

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
            let messages = of(p.PhysicalDeviceObject.addr(), true);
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
