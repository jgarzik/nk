//! What the runtime library asks a file system's devices, and the small
//! answers it gives about the volume: Windows' `FsRtlIssueDeviceIoControl`
//! and the routines over it, the correlation id of a volume, the
//! extra-create-parameter list of a create request, whether the volume
//! start-up applications have run, and the disk counters.

#![allow(non_snake_case)]

use crate::debug;
use crate::memory::pool;
use crate::object::object::ObRef;
use alloc::vec::Vec;
use nk_kcore::BootOnce;
use nk_ntabi::io::{DEVICE_OBJECT, IO_STATUS_BLOCK, IRP, KEVENT};
use nk_ntabi::status::*;

/// The pool tag of a request's block.
const TAG: u32 = u32::from_le_bytes(*b"FSio");

/// `IOCTL_MOUNTDEV_QUERY_STABLE_GUID`.
const IOCTL_MOUNTDEV_QUERY_STABLE_GUID: u32 = 0x004D_0018;

/// `IRP_CREATE_OPERATION` in an IRP's `Flags`.
const IRP_CREATE_OPERATION: u32 = 0x80;

/// Send a device-control request with `input` to `device` itself, as
/// `FsRtlIssueDeviceIoControl` does, `stack_flags` or'ed into its stack
/// location's `Flags`, and wait for it. The status and, on success, the
/// first `Information` bytes of an `output_length`-byte answer.
///
/// The event, status block and buffers are in one pool block, which a
/// driver that returns without completing the request keeps for good
/// (as `io::stack` leaves a request).
///
/// # Safety
/// `device` is a live device object. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe fn io_control(
    device: *mut DEVICE_OBJECT,
    code: u32,
    stack_flags: u8,
    input: &[u8],
    output_length: usize,
) -> (NTSTATUS, Vec<u8>) {
    #[repr(C)]
    struct Waiting {
        done: KEVENT,
        status_block: IO_STATUS_BLOCK,
    }
    let (Ok(input_len), Ok(output_len)) =
        (u32::try_from(input.len()), u32::try_from(output_length))
    else {
        return (STATUS_INVALID_PARAMETER, Vec::new());
    };
    let header = size_of::<Waiting>();
    let Ok(mut block_owner) = pool::PoolBlock::try_alloc(header + input.len() + output_length, TAG)
    else {
        return (STATUS_INSUFFICIENT_RESOURCES, Vec::new());
    };
    let block = block_owner.as_mut_ptr();
    let done = block
        .wrapping_add(core::mem::offset_of!(Waiting, done))
        .cast::<KEVENT>();
    // SAFETY: `done` points to the `KEVENT` slot inside the fresh pool allocation `block`.
    unsafe {
        crate::kcore::wait::init_event_raw(done, crate::kcore::EventKind::Notification, false)
    };
    let status_block = block
        .wrapping_add(core::mem::offset_of!(Waiting, status_block))
        .cast::<IO_STATUS_BLOCK>();
    // SAFETY: `status_block` points to the writable `IO_STATUS_BLOCK` slot inside `block`.
    unsafe {
        status_block.write(IO_STATUS_BLOCK {
            Status: STATUS_PENDING,
            Information: 0,
        })
    };
    let input_at = block.wrapping_add(header);
    // SAFETY: `input` is readable and `input_at` has `input.len()` writable bytes within `block`.
    unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), input_at, input.len()) };
    let output_at = input_at.wrapping_add(input.len());
    // SAFETY: `device` is a live device object and `input_at`/`output_at`/`done`/`status_block`
    // remain valid inside `block` until the request completes.
    let dev = unsafe { crate::io::device::DevPtr::from_raw(device) };
    // SAFETY: `input_at`/`output_at`/`done`/`status_block` stay live in `block` until completion.
    let request: *mut IRP = unsafe {
        crate::io::build::build_device_ioctl_request(
            code,
            &dev,
            input_at.cast(),
            input_len,
            output_at.cast(),
            output_len,
            false,
            done,
            status_block,
        )
    };
    if request.is_null() {
        drop(block_owner);
        return (STATUS_INSUFFICIENT_RESOURCES, Vec::new());
    }
    // SAFETY: `request` is a valid freshly-built `IRP` with a next stack location.
    let next = unsafe { (*request).CurrentStackLocation }.wrapping_sub(1);
    // SAFETY: `next` points to the valid next `IO_STACK_LOCATION` for `request`.
    unsafe { (*next).Flags |= stack_flags };
    // SAFETY: `device` is a live device object and `request` is a valid initialized `IRP`.
    let returned =
        unsafe { crate::io::irp::call_driver(device, request, &crate::kcore::seh::Guard::Nothing) };
    if returned != STATUS_PENDING {
        // SAFETY: `done` is an initialized `KEVENT` in `block`.
        let signaled = unsafe { crate::kcore::wait::read_state_event_raw(done) };
        if signaled == 0 {
            debug::verify(format_args!(
                "a driver returned {:#010x} for control code {code:#x} without completing \
                 the request",
                returned.cast_unsigned()
            ));
            let _ = block_owner.into_raw();
            return (returned, Vec::new());
        }
    }
    // SAFETY: `done` is an initialized `KEVENT` and caller is at `PASSIVE_LEVEL`.
    unsafe { crate::kcore::wait::wait(Some(done.cast()), None) };
    // SAFETY: `status_block` was initialized before dispatch and completed before `done` signaled.
    let IO_STATUS_BLOCK {
        Status: status,
        Information: information,
    } = unsafe { status_block.read() };
    let answer = if nt_success(status) {
        let n = information.min(output_length);
        // SAFETY: `output_at` is readable for `n <= output_length` bytes inside `block`.
        unsafe { crate::foreign::ForeignSlice::from_raw(output_at, n) }
            .and_then(|v| v.try_to_vec())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    drop(block_owner);
    (status, answer)
}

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

/// [`FsRtlGetEcpListFromIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetecplistfromirp):
/// a create request's list of extra create parameters (null: NK's
/// creates carry none), or `STATUS_INVALID_PARAMETER` for any other
/// request; the list is where Windows keeps it, `UserBuffer`.
///
/// Return the `ECP_LIST` pointer attached to a create IRP (`IRP.UserBuffer`).
pub(crate) fn ecp_list_from_irp(
    view: &crate::io::irp::DrvIrp<'_>,
) -> Result<*mut core::ffi::c_void, NTSTATUS> {
    if view.flags() & IRP_CREATE_OPERATION == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(view.user_buffer())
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

/// `\Device\VolumesSafeForWriteAccess`: the event smss signals once the
/// programs it runs on the volumes at start-up (`autochk`) are done. As
/// Windows' `FsRtlInitializeSmssEvent` makes it: permanent, a notification
/// event, not signalled, with the kernel's default security.
static SMSS_EVENT: BootOnce<ObRef<KEVENT>> = BootOnce::new();

/// Set once the event has been seen signalled: Windows' flag
/// (`FsRtlpVolumeStartupApplicationsComplete`) is set once, by a work item
/// that waits for the event, and never cleared.
static STARTUP_DONE: BootOnce<()> = BootOnce::new();

/// Make the event smss signals.
pub(crate) fn init_smss_event() -> Result<(), NTSTATUS> {
    let event = crate::object::create_permanent_event("\\Device\\VolumesSafeForWriteAccess")?;
    SMSS_EVENT.init(event);
    Ok(())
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

/// `FT_BALANCED_READ_MODE`: a mirrored volume reads from all its members.
const FT_BALANCED_READ_MODE: u32 = 0x0066_001B;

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

/// `IOCTL_STORAGE_QUERY_PROPERTY`.
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
/// `SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE`.
const SSINFO_FLAGS_ALIGNED: u32 = 0x0000_0003;

/// Windows `FILE_FS_SECTOR_SIZE_INFORMATION` (28 bytes).
#[repr(C)]
pub(crate) struct FileFsSectorSizeInformation {
    pub logical_bytes_per_sector: u32,
    pub physical_bytes_per_sector_for_atomicity: u32,
    pub physical_bytes_per_sector_for_performance: u32,
    pub fs_effective_physical_bytes_per_sector_for_atomicity: u32,
    pub flags: u32,
    pub byte_offset_for_sector_alignment: u32,
    pub byte_offset_for_partition_alignment: u32,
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
