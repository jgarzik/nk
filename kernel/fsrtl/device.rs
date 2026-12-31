//! What the runtime library asks a file system's devices, and the small
//! answers it gives about the volume: Windows' `FsRtlIssueDeviceIoControl`
//! and the routines over it, the correlation id of a volume, the
//! extra-create-parameter list of a create request, whether the volume
//! start-up applications have run, and the disk counters.

#![allow(non_snake_case)]

pub(super) use crate::debug;
use crate::lib::kcore::BootOnce;
pub(super) use crate::memory::pool;
pub(super) use crate::object::object::ObRef;
use alloc::vec::Vec;
pub(super) use nk_ntabi::io::{DEVICE_OBJECT, IO_STATUS_BLOCK, IRP, KEVENT};
pub(super) use nk_ntabi::status::*;

/// The pool tag of a request's block.
const TAG: u32 = u32::from_le_bytes(*b"FSio");

/// `IOCTL_MOUNTDEV_QUERY_STABLE_GUID`.
pub(super) const IOCTL_MOUNTDEV_QUERY_STABLE_GUID: u32 = 0x004D_0018;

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

/// `\Device\VolumesSafeForWriteAccess`: the event smss signals once the
/// programs it runs on the volumes at start-up (`autochk`) are done. As
/// Windows' `FsRtlInitializeSmssEvent` makes it: permanent, a notification
/// event, not signalled, with the kernel's default security.
pub(super) static SMSS_EVENT: BootOnce<ObRef<KEVENT>> = BootOnce::new();

/// Set once the event has been seen signalled: Windows' flag
/// (`FsRtlpVolumeStartupApplicationsComplete`) is set once, by a work item
/// that waits for the event, and never cleared.
pub(super) static STARTUP_DONE: BootOnce<()> = BootOnce::new();

/// Make the event smss signals.
pub(crate) fn init_smss_event() -> Result<(), NTSTATUS> {
    let event = crate::object::create_permanent_event("\\Device\\VolumesSafeForWriteAccess")?;
    SMSS_EVENT.init(event);
    Ok(())
}

/// `FT_BALANCED_READ_MODE`: a mirrored volume reads from all its members.
pub(super) const FT_BALANCED_READ_MODE: u32 = 0x0066_001B;

/// `IOCTL_STORAGE_QUERY_PROPERTY`.
pub(super) const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
/// `SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE`.
pub(super) const SSINFO_FLAGS_ALIGNED: u32 = 0x0000_0003;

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
