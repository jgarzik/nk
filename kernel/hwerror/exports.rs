//! WDK driver DDI exports for WHEA hardware error sources (`Whea*`).

#![allow(non_snake_case)]

use super::{
    Descriptor, DriverContext, SOURCES, add, add_device_driver, finish_device_driver_report,
    next_record_id, prepare_device_driver_report, remove_error_source,
};
use crate::foreign::ForeignSlice;
use crate::kcore::{bugcheck, time};
use crate::lib::hwerror::{Packet, Routines};
use core::ffi::c_void;
use nk_ntabi::ex::GUID;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};
use nk_ntabi::whea::{
    WHEA_ERR_SEV_FATAL, WHEA_ERROR_PACKET_V2, WHEA_ERROR_RECORD_HEADER,
    WHEA_ERROR_SOURCE_CONFIGURATION, WHEA_ERROR_SOURCE_CONFIGURATION_DEVICE_DRIVER_V1,
    WHEA_ERROR_SOURCE_DESCRIPTOR, WHEA_EVENT_LOG_ENTRY_HEADER,
};

/// [`WheaAddErrorSourceDeviceDriverV1`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaadderrorsourcedevicedriverv1).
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
    match crate::lib::hwerror::v2_of_v1(&v1, max_data_length) {
        Ok(v2) => add_device_driver(DriverContext(context), &v2, num_buffers),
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

/// [`WheaAddErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaadderrorsource).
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
    add(&descriptor, DriverContext(context), None)
}

/// [`WheaConfigureErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaconfigureerrorsource).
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

/// [`WheaUnconfigureErrorSource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheaunconfigureerrorsource).
pub(crate) extern "C" fn WheaUnconfigureErrorSource(kind: u32) -> NTSTATUS {
    SOURCES.lock().configurations.unconfigure(kind)
}

/// [`WheaInitializeRecordHeader`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheainitializerecordheader).
///
/// # Safety
/// `header` is null or points to writable room for a record header.
pub(crate) unsafe extern "C" fn WheaInitializeRecordHeader(
    header: *mut WHEA_ERROR_RECORD_HEADER,
) -> NTSTATUS {
    if header.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let fresh = crate::lib::hwerror::record_header(time::system_time(), next_record_id());
    // SAFETY: `header` is non-null and writable per caller contract.
    unsafe { header.write_unaligned(fresh) };
    STATUS_SUCCESS
}

/// [`WheaLogInternalEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-whealoginternalevent).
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

/// `WheaReportHwErrorDeviceDriverEx`.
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

/// `WheaReportFatalHwErrorDeviceDriverEx`.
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

/// [`WheaReportHwError`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-wheareporthwerror).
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
    match crate::lib::hwerror::packet(head.ErrorSeverity, head.Flags, found_kind.is_some()) {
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
