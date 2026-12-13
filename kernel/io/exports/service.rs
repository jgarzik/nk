//! WDK driver DDI exports extracted from `kernel/io/service.rs`.

#![allow(non_snake_case)]

use super::super::service::*;
use nk_ntabi::status::*;

/// `IoCreateArcName` (undocumented; `ntddk.h` declares it): give the
/// disk `device` its ARC names (`\ArcName\multi(0)disk(0)rdisk(N)`),
/// as links to its partitions, if the loader named it among the disks
/// it saw. Windows matches the disk against the loader's table of ARC
/// disks and answers `STATUS_NOT_SUPPORTED` when the table holds none
/// that matches; `partmgr.sys` notes a success. NK's loader is UEFI's
/// and its table is empty, so that is the answer for every disk, as on
/// Windows with such a loader, and no name is made.
#[allow(non_snake_case)]
pub(crate) extern "C" fn IoCreateArcName(_device: *mut nk_ntabi::io::DEVICE_OBJECT) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// `IoGetBootDiskInformationLite` (undocumented; `ntddk.h` declares it):
/// a pool block the caller frees, listing the disks the loader booted
/// from and found the system on. NK's loader is UEFI's: it names no ARC
/// disk, so the list is empty, as Windows' is for a loader that names
/// none. Once the system has started, `STATUS_TOO_LATE`, as on Windows.
///
/// # Safety
/// `information` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetBootDiskInformationLite(
    information: *mut *mut u8,
) -> NTSTATUS {
    if STARTED.is_initialized() {
        return STATUS_TOO_LATE;
    }
    let Ok(mut block) =
        crate::memory::pool::PoolBlock::try_alloc(BOOT_DISK_HEADER, u32::from_le_bytes(*b"IoBd"))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `block` is freshly allocated for `BOOT_DISK_HEADER` (>= 4) writable bytes.
    unsafe { block.as_mut_ptr().cast::<u32>().write_unaligned(0) };
    // SAFETY: caller guarantees `information` points to writable `*mut u8` storage.
    unsafe { information.write(block.into_raw()) };
    STATUS_SUCCESS
}
