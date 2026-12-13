//! WDK driver DDI exports extracted from `kernel/fsrtl/device.rs`.

#![allow(non_snake_case)]

use super::super::device::*;
use nk_ntabi::io::{DEVICE_OBJECT, IRP};

/// [`FsRtlVolumeDeviceToCorrelationId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlvolumedevicetocorrelationid):
/// the volume's stable GUID, as its device answers
/// `IOCTL_MOUNTDEV_QUERY_STABLE_GUID`; for a volume that does not
/// answer, the GUID of its name (`IoVolumeDeviceToGuid`), as Windows
/// falls back.
///
/// # Safety
/// `device` is a volume's device object; `guid` is writable for 16
/// bytes. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn FsRtlVolumeDeviceToCorrelationId(
    device: *mut DEVICE_OBJECT,
    guid: *mut [u8; 16],
) -> NTSTATUS {
    // SAFETY: per the contract.
    let (status, answer) =
        unsafe { io_control(device, IOCTL_MOUNTDEV_QUERY_STABLE_GUID, 0, &[], 16) };
    if !nt_success(status) {
        // SAFETY: per the contract.
        let dev = unsafe { crate::io::device::DevPtr::from_raw(device) };
        return match crate::io::guid::volume_device_to_guid(&dev) {
            Ok(g) => {
                // SAFETY: per the contract; `GUID` is 16 bytes.
                unsafe { guid.cast::<nk_ntabi::ex::GUID>().write_unaligned(g) };
                STATUS_SUCCESS
            }
            Err(st) => st,
        };
    }
    let mut out = [0u8; 16];
    let n = answer.len().min(16);
    out[..n].copy_from_slice(&answer[..n]);
    // SAFETY: per the contract.
    unsafe { guid.write_unaligned(out) };
    status
}

/// # Safety
/// `irp` is a request; `list` is writable.
pub(crate) unsafe extern "C" fn FsRtlGetEcpListFromIrp(
    irp: *mut IRP,
    list: *mut *mut core::ffi::c_void,
) -> NTSTATUS {
    // SAFETY: `irp` is a live `IRP` supplied by the caller.
    let view = unsafe { crate::io::irp::DrvIrp::from_driver(irp) };
    match ecp_list_from_irp(&view) {
        Ok(user_buffer) => {
            // SAFETY: `list` is a writable caller-supplied output pointer.
            unsafe { list.write_unaligned(user_buffer) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `FsRtlAreVolumeStartupApplicationsComplete`: whether smss has said
/// that the programs it runs on volumes at start-up (`autochk`) are done,
/// by signalling `\Device\VolumesSafeForWriteAccess`. Windows learns it
/// from a work item that waits for the event; NK reads the event's state
/// when asked, and remembers once it is signalled.
pub(crate) extern "C" fn FsRtlAreVolumeStartupApplicationsComplete() -> u8 {
    if STARTUP_DONE.try_get().is_some() {
        return 1;
    }
    match SMSS_EVENT.try_get() {
        Some(event) if crate::object::event::event_ref_signaled(event) => {
            // Another caller may have latched it first: either way, done.
            STARTUP_DONE.get_or_init(|| ());
            1
        }
        _ => 0,
    }
}

/// [`FsRtlUpdateDiskCounters`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlupdatediskcounters):
/// per-processor disk I/O byte accounting (no-op in NK; Windows exposes no
/// reader for these counters).
pub(crate) extern "C" fn FsRtlUpdateDiskCounters(_read: u64, _written: u64) {}

/// [`FsRtlBalanceReads`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlbalancereads):
/// ask a volume to spread reads over its mirrors, as Windows asks it: a
/// control request to the device named, whose answer is the status (a
/// volume that is no mirror refuses it).
///
/// # Safety
/// `device` is a live device object. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn FsRtlBalanceReads(device: *mut DEVICE_OBJECT) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { io_control(device, FT_BALANCED_READ_MODE, 0, &[], 0).0 }
}

/// [`FsRtlGetSectorSizeInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetsectorsizeinformation):
/// query logical/physical sector geometry for `device` via
/// `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageAccessAlignmentProperty`), falling
/// back to `device->SectorSize` (or 512) if the storage stack does not report
/// alignment descriptors.
///
/// # Safety
/// `device` is a live device object; `sector_size_info` is writable (28 bytes).
pub(crate) unsafe extern "C" fn FsRtlGetSectorSizeInformation(
    device: *mut DEVICE_OBJECT,
    sector_size_info: *mut FileFsSectorSizeInformation,
) -> NTSTATUS {
    if device.is_null() || sector_size_info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // `STORAGE_PROPERTY_QUERY` { PropertyId = StorageAccessAlignmentProperty (6),
    // QueryType = PropertyStandardQuery (0), AdditionalParameters = 0 }.
    let mut query = [0u8; 12];
    query[0..4].copy_from_slice(&6u32.to_le_bytes());
    // SAFETY: per caller contract.
    let (st, ans) = unsafe { io_control(device, IOCTL_STORAGE_QUERY_PROPERTY, 0, &query, 28) };
    let info = if nt_success(st) && ans.len() >= 28 {
        // `STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR` layout (28 bytes):
        // +0: Version, +4: Size, +8: BytesPerCacheLine, +12: BytesOffsetForCacheAlignment,
        // +16: BytesPerLogicalSector, +20: BytesPerPhysicalSector, +24: BytesOffsetForSectorAlignment
        let logical = u32::from_le_bytes([ans[16], ans[17], ans[18], ans[19]]).max(512);
        let physical = u32::from_le_bytes([ans[20], ans[21], ans[22], ans[23]]).max(logical);
        let align_off = u32::from_le_bytes([ans[24], ans[25], ans[26], ans[27]]);
        FileFsSectorSizeInformation {
            logical_bytes_per_sector: logical,
            physical_bytes_per_sector_for_atomicity: physical,
            physical_bytes_per_sector_for_performance: physical,
            fs_effective_physical_bytes_per_sector_for_atomicity: physical,
            flags: if align_off == 0 {
                SSINFO_FLAGS_ALIGNED
            } else {
                0
            },
            byte_offset_for_sector_alignment: align_off,
            byte_offset_for_partition_alignment: 0,
        }
    } else {
        // SAFETY: `device` is a live `DEVICE_OBJECT`.
        let dev_sector = u32::from(unsafe { (*device).SectorSize });
        let sector = if dev_sector >= 512 { dev_sector } else { 512 };
        FileFsSectorSizeInformation {
            logical_bytes_per_sector: sector,
            physical_bytes_per_sector_for_atomicity: sector,
            physical_bytes_per_sector_for_performance: sector,
            fs_effective_physical_bytes_per_sector_for_atomicity: sector,
            flags: SSINFO_FLAGS_ALIGNED,
            byte_offset_for_sector_alignment: 0,
            byte_offset_for_partition_alignment: 0,
        }
    };
    // SAFETY: per caller contract.
    unsafe { sector_size_info.write_unaligned(info) };
    STATUS_SUCCESS
}
