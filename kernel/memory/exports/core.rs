//! WDK driver DDI exports extracted from `kernel/memory/mod.rs`.

#![allow(non_snake_case)]

use super::super::*;
use crate::lib::memory::Pa;

/// `MmGetPhysicalMemoryRangesEx`: extended wrapper over
/// [`MmGetPhysicalMemoryRanges`] (imported by `dxgmms2.sys`; `_flags` is
/// reserved and ignored).
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmGetPhysicalMemoryRangesEx(_flags: u32) -> *mut PhysicalMemoryRange {
    physical_memory_ranges()
}

/// `MmIsIoSpaceActive`: return `1` if the physical I/O range `[start, start + count)`
/// is actively mapped in system I/O space (imported by `dxgmms1.sys` / `dxgmms2.sys`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmIsIoSpaceActive(start_address: i64, number_of_bytes: usize) -> u8 {
    if number_of_bytes == 0 {
        return 0;
    }
    let Ok(start) = u64::try_from(start_address) else {
        return 0;
    };
    let Some(end) = start.checked_add(number_of_bytes as u64) else {
        return 0;
    };
    u8::from(io::is_io_space_active(Pa::new(start), Pa::new(end)))
}

#[allow(non_snake_case)]
pub(crate) extern "C" fn MmGetPhysicalMemoryRanges() -> *mut PhysicalMemoryRange {
    physical_memory_ranges()
}

/// `MmLoadSystemImage`: load a kernel-mode PE image (`win32kbase.sys`,
/// `win32kfull.sys`, `cdd.dll`, etc.) into system address space
/// (`_name_prefix` is unused).
///
/// # Safety
/// `image_file_name` points to a readable `UNICODE_STRING`; `section_object`
/// and `image_base_address` are writable when non-null.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must call `memory::load_system_image`")]
pub(crate) unsafe extern "C" fn MmLoadSystemImage(
    image_file_name: *const nk_ntabi::io::UNICODE_STRING,
    _name_prefix: *const nk_ntabi::io::UNICODE_STRING,
    loaded_base_name: *const nk_ntabi::io::UNICODE_STRING,
    load_flags: u32,
    section_object: *mut *mut core::ffi::c_void,
    image_base_address: *mut *mut core::ffi::c_void,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::*;
    if image_file_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let wide = unsafe { crate::rtl::copy_unicode(image_file_name) };
    let loaded = (!loaded_base_name.is_null()).then(|| {
        // SAFETY: per the contract.
        unsafe { crate::rtl::copy_unicode(loaded_base_name) }
    });
    let (st, section, base) = load_system_image(
        &wide,
        loaded.as_deref(),
        load_flags,
        !section_object.is_null(),
    );
    if !base.is_null() && !image_base_address.is_null() {
        // SAFETY: per the contract.
        unsafe { image_base_address.write_unaligned(base) };
    }
    if (nt_success(st) || st == STATUS_IMAGE_ALREADY_LOADED) && !section_object.is_null() {
        // SAFETY: per the contract.
        unsafe { section_object.write_unaligned(section) };
    }
    st
}

/// `MmUnloadSystemImage`: unload a system image previously loaded by [`MmLoadSystemImage`].
///
/// # Safety
/// `section_object` is null or a handle returned by [`MmLoadSystemImage`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmUnloadSystemImage(
    section_object: *mut core::ffi::c_void,
) -> nk_ntabi::status::NTSTATUS {
    unload_system_image(section_object.addr());
    nk_ntabi::status::STATUS_SUCCESS
}

/// `MmPrefetchVirtualAddresses`: prefetch hint (no-op on NK; all parameters
/// are ignored).
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmPrefetchVirtualAddresses(
    _number_of_lists: usize,
    _read_lists: *const core::ffi::c_void,
    _flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    nk_ntabi::status::STATUS_SUCCESS
}
