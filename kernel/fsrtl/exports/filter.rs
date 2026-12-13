//! WDK driver DDI exports for file system filter callbacks.

#![allow(non_snake_case)]

/// The pool tag of the copy.
const TAG: u32 = u32::from_le_bytes(*b"FSmg");
use crate::memory::pool;
use nk_ntabi::io::DRIVER_OBJECT;
use nk_ntabi::status::*;

/// `FsRtlRegisterFileSystemFilterCallbacks`: keep a copy of the
/// driver's callbacks.
///
/// # Safety
/// `driver` is null or a driver object; `callbacks` is null or an
/// `FS_FILTER_CALLBACKS` whose first `ULONG` gives its size.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlRegisterFileSystemFilterCallbacks(
    driver: *mut DRIVER_OBJECT,
    callbacks: *const u32,
) -> NTSTATUS {
    if driver.is_null() || callbacks.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `callbacks` is a valid `FS_FILTER_CALLBACKS` whose leading `ULONG` holds its size.
    let size = unsafe { callbacks.read_unaligned() } as usize;
    let Ok(copy_block) = pool::PoolBlock::try_alloc(size, TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let copy = copy_block.into_raw();
    // SAFETY: `callbacks` is readable for `size` bytes and `copy` is a fresh `size`-byte pool block.
    unsafe { core::ptr::copy_nonoverlapping(callbacks.cast::<u8>(), copy, size) };
    // SAFETY: `driver` is a live `DRIVER_OBJECT` supplied by the caller.
    let ext = unsafe { (*driver).DriverExtension };
    // SAFETY: `ext` is the live `DRIVER_EXTENSION` belonging to `driver`.
    unsafe { (*ext).FsFilterCallbacks = copy.cast() };
    STATUS_SUCCESS
}
