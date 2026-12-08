//! The error log: how a driver reports what went wrong with a device
//! ([`IoAllocateErrorLogEntry`], [`IoWriteErrorLogEntry`]).
//!
//! On Windows a written packet goes to the event-log service. NK has
//! none: writing a packet prints one line to the boot log, naming the
//! driver, the device and the error, and frees the packet. The line is
//! there for bringing a driver up: it says what a Microsoft driver
//! complained about.
//!
//! A packet is allocated as the pinned kernel allocates it: behind a
//! header of the I/O manager's (`ERROR_LOG_ENTRY`), within Windows'
//! size limits, counted against Windows' limit on the bytes of packets
//! outstanding, and holding a reference on its device and its driver
//! object until it is written.

#![allow(non_snake_case)]

use crate::memory::pool;
use crate::{debug, kcore, object};
use alloc::string::String;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::io::*;

/// Pool tag of error-log packets, as Windows spells it.
const TAG: u32 = u32::from_le_bytes(*b"IoEr");

/// The bytes of the packets allocated and not yet written.
// ATOMIC(stat): outstanding error-log packet byte count
static OUTSTANDING: AtomicU32 = AtomicU32::new(0);

/// [`IoAllocateErrorLogEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateerrorlogentry):
/// a zeroed packet of `entry_size` bytes for `io_object`, a device or a
/// driver object. Null, as on Windows, for a size outside the limits
/// (`nk_ntabi::io::error_log_allocation`), for an object that is
/// neither, without memory, and while too many bytes of packets are
/// outstanding.
///
/// # Safety
/// `io_object` is null or a live device or driver object.
pub(crate) unsafe extern "C" fn IoAllocateErrorLogEntry(
    io_object: *mut c_void,
    entry_size: u8,
) -> *mut c_void {
    if io_object.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `io_object` is a live device or driver object beginning with its `i16` type tag.
    let obj_type = unsafe { io_object.cast::<i16>().read() };
    let (device, driver) = match obj_type {
        IO_TYPE_DEVICE => {
            // SAFETY: `io_object` was identified as a live `DEVICE_OBJECT` via its `IO_TYPE_DEVICE` tag.
            let dev = unsafe { super::device::DevPtr::from_raw(io_object.cast::<DEVICE_OBJECT>()) };
            (dev.as_ptr(), dev.driver_object())
        }
        IO_TYPE_DRIVER => (core::ptr::null_mut(), io_object.cast::<DRIVER_OBJECT>()),
        _ => return core::ptr::null_mut(),
    };
    let Some(total) = error_log_allocation(entry_size) else {
        return core::ptr::null_mut();
    };
    let (Ok(total_i16), Ok(total_u32)) = (i16::try_from(total), u32::try_from(total)) else {
        return core::ptr::null_mut();
    };
    if OUTSTANDING.fetch_add(total_u32, Ordering::AcqRel) > ERROR_LOG_OUTSTANDING_LIMIT {
        OUTSTANDING.fetch_sub(total_u32, Ordering::AcqRel);
        return core::ptr::null_mut();
    }
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(total, TAG) else {
        OUTSTANDING.fetch_sub(total_u32, Ordering::AcqRel);
        return core::ptr::null_mut();
    };
    let entry = block.as_mut_ptr().cast::<ERROR_LOG_ENTRY>();
    let device_raw = if device.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: `device` is a live object; the reference is owned by `entry` until written or freed.
        unsafe { object::object::ObRef::<DEVICE_OBJECT>::new_typed(device) }.into_typed_raw()
    };
    let driver_raw = if driver.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: `driver` is a live object; the reference is owned by `entry` until written or freed.
        unsafe { object::object::ObRef::<DRIVER_OBJECT>::new_typed(driver) }.into_typed_raw()
    };
    // SAFETY: `entry` is a fresh zeroed block of `total` bytes.
    unsafe { (*entry).Type = IO_TYPE_ERROR_LOG };
    // SAFETY: `entry` is a fresh zeroed block of `total` bytes.
    unsafe { (*entry).Size = total_i16 };
    // SAFETY: `entry` is a fresh zeroed block of `total` bytes.
    unsafe { (*entry).DeviceObject = device_raw };
    // SAFETY: `entry` is a fresh zeroed block of `total` bytes.
    unsafe { (*entry).DriverObject = driver_raw };
    block
        .into_raw()
        .cast::<ERROR_LOG_ENTRY>()
        .wrapping_add(1)
        .cast()
}

/// A counted string, as text for the log.
///
/// # Safety
/// `name` is a valid counted string, or one with no buffer.
unsafe fn text(name: UNICODE_STRING) -> String {
    if name.Buffer.is_null() {
        return String::new();
    }
    let count = usize::from(name.Length) / 2;
    let iter = (0..count).map(|i| {
        let elem = name.Buffer.wrapping_add(i);
        // SAFETY: `i < count` keeps `elem` within `name.Buffer`'s `Length` bytes; unaligned read avoids aliasing driver memory.
        unsafe { elem.read_unaligned() }
    });
    char::decode_utf16(iter)
        .map(|c| c.ok().filter(|c| c.is_ascii_graphic()).unwrap_or('?'))
        .collect()
}

/// [`IoWriteErrorLogEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowriteerrorlogentry):
/// the driver has filled the packet in. NK has no event log to queue it
/// to: it prints
/// `NK-ERRORLOG driver=<name> device=<name or address> code=<ErrorCode>
/// final=<FinalStatus> unique=<UniqueErrorValue> major=<MajorFunctionCode>
/// dump=<DumpDataSize>`,
/// lets go of the device and the driver object, and frees the packet.
///
/// # Safety
/// `packet` came from `IoAllocateErrorLogEntry` and has not been
/// written.
pub(crate) unsafe extern "C" fn IoWriteErrorLogEntry(packet: *mut c_void) {
    let entry = packet.cast::<ERROR_LOG_ENTRY>().wrapping_sub(1);
    // SAFETY: caller guarantees `packet` came from `IoAllocateErrorLogEntry` behind an `ERROR_LOG_ENTRY` header.
    let entry_type = unsafe { (*entry).Type };
    if entry_type != IO_TYPE_ERROR_LOG {
        debug::bugcheck(format_args!(
            "IoWriteErrorLogEntry: {packet:p} is not an error-log packet"
        ));
    }
    // Stamped as Windows stamps it, though nothing reads it later.
    let now = kcore::time::system_time() as i64;
    // SAFETY: `entry` is a verified live `ERROR_LOG_ENTRY` owned by this call.
    unsafe { (*entry).TimeStamp = now };
    // SAFETY: `entry` is a verified live `ERROR_LOG_ENTRY`.
    let device = unsafe { (*entry).DeviceObject };
    // SAFETY: `entry` is a verified live `ERROR_LOG_ENTRY`.
    let driver = unsafe { (*entry).DriverObject };
    let packet_ptr = packet.cast::<IO_ERROR_LOG_PACKET>();
    let driver_name = if driver.is_null() {
        String::new()
    } else {
        // SAFETY: `driver` is kept alive by the reference held in `entry`.
        let drv_name = unsafe { (*driver).DriverName };
        // SAFETY: `drv_name` is the live driver's `UNICODE_STRING`.
        unsafe { text(drv_name) }
    };
    let info = if device.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: `device` is kept alive by the reference held in `entry`.
        unsafe { object::object::name_info(device.cast()) }
    };
    // A device with no name is known by its address.
    let device_name = if info.is_null() {
        alloc::format!("{device:p}")
    } else {
        let name_slot = info
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::ob::OBJECT_HEADER_NAME_INFO,
                Name
            ))
            .cast::<UNICODE_STRING>();
        // SAFETY: `info` points to `device`'s initialized `OBJECT_HEADER_NAME_INFO`.
        let dev_name = unsafe { name_slot.read() };
        // SAFETY: `dev_name` is the live device's `UNICODE_STRING`.
        unsafe { text(dev_name) }
    };
    // SAFETY: `packet_ptr` points to the driver-filled `IO_ERROR_LOG_PACKET`.
    let error_code = unsafe { (*packet_ptr).ErrorCode }.cast_unsigned();
    // SAFETY: `packet_ptr` points to the driver-filled `IO_ERROR_LOG_PACKET`.
    let final_status = unsafe { (*packet_ptr).FinalStatus }.cast_unsigned();
    // SAFETY: `packet_ptr` points to the driver-filled `IO_ERROR_LOG_PACKET`.
    let unique_error = unsafe { (*packet_ptr).UniqueErrorValue };
    // SAFETY: `packet_ptr` points to the driver-filled `IO_ERROR_LOG_PACKET`.
    let major_fn = unsafe { (*packet_ptr).MajorFunctionCode };
    // SAFETY: `packet_ptr` points to the driver-filled `IO_ERROR_LOG_PACKET`.
    let dump_size = unsafe { (*packet_ptr).DumpDataSize };
    kprintln!(
        "NK-ERRORLOG driver={} device={device_name} code={error_code:#010x} final={final_status:#010x} \
         unique={unique_error:#x} major={major_fn:#x} dump={dump_size}",
        if driver_name.is_empty() {
            "?"
        } else {
            &driver_name
        },
    );
    // SAFETY: `entry` is a verified live `ERROR_LOG_ENTRY`.
    let total = u32::try_from(unsafe { (*entry).Size }).unwrap_or(0);
    // SAFETY: `entry` is uniquely owned and being retired.
    unsafe { (*entry).Type = 0 };
    if !device.is_null() {
        // SAFETY: adopts and drops the reference taken in `IoAllocateErrorLogEntry`.
        drop(unsafe { object::object::ObRef::<DEVICE_OBJECT>::adopt_typed(device) });
    }
    if !driver.is_null() {
        // SAFETY: adopts and drops the reference taken in `IoAllocateErrorLogEntry`.
        drop(unsafe { object::object::ObRef::<DRIVER_OBJECT>::adopt_typed(driver) });
    }
    // SAFETY: `entry` was pool-allocated by `IoAllocateErrorLogEntry` and is no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(entry.cast()) });
    OUTSTANDING.fetch_sub(total, Ordering::AcqRel);
}

/// [`IoFreeErrorLogEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeerrorlogentry):
/// release an error-log packet allocated by [`IoAllocateErrorLogEntry`] without
/// logging it.
///
/// # Safety
/// `packet` is null or came from `IoAllocateErrorLogEntry` and has not been
/// written or freed.
pub(crate) unsafe extern "C" fn IoFreeErrorLogEntry(packet: *mut c_void) {
    if packet.is_null() {
        return;
    }
    let entry = packet.cast::<ERROR_LOG_ENTRY>().wrapping_sub(1);
    // SAFETY: caller guarantees `packet` came from `IoAllocateErrorLogEntry` behind an `ERROR_LOG_ENTRY` header.
    let entry_type = unsafe { (*entry).Type };
    if entry_type != IO_TYPE_ERROR_LOG {
        debug::bugcheck(format_args!(
            "IoFreeErrorLogEntry: {packet:p} is not an error-log packet"
        ));
    }
    // SAFETY: `entry` is a verified live `ERROR_LOG_ENTRY`.
    let device = unsafe { (*entry).DeviceObject };
    // SAFETY: `entry` is a verified live `ERROR_LOG_ENTRY`.
    let driver = unsafe { (*entry).DriverObject };
    // SAFETY: `entry` is a verified live `ERROR_LOG_ENTRY`.
    let total = u32::try_from(unsafe { (*entry).Size }).unwrap_or(0);
    // SAFETY: `entry` is uniquely owned and being freed.
    unsafe { (*entry).Type = 0 };
    if !device.is_null() {
        // SAFETY: adopts and drops the reference taken in `IoAllocateErrorLogEntry`.
        drop(unsafe { object::object::ObRef::<DEVICE_OBJECT>::adopt_typed(device) });
    }
    if !driver.is_null() {
        // SAFETY: adopts and drops the reference taken in `IoAllocateErrorLogEntry`.
        drop(unsafe { object::object::ObRef::<DRIVER_OBJECT>::adopt_typed(driver) });
    }
    // SAFETY: `entry` was pool-allocated by `IoAllocateErrorLogEntry` and is no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(entry.cast()) });
    OUTSTANDING.fetch_sub(total, Ordering::AcqRel);
}
