//! WDK driver DDI exports extracted from `kernel/hal/variables.rs`.

#![allow(non_snake_case)]

use super::super::variables::*;
use super::super::{EfiGuid as Guid, runtime_services};
use crate::lib::hal::variables::{self as rules};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::status::*;

/// `NtGetEnvironmentVariableEx`: read the firmware variable `name` of
/// vendor `vendor_guid` into `value`. `value_length` is the buffer's
/// size and is given the variable's (with `STATUS_BUFFER_TOO_SMALL`,
/// the size needed); `attributes`, if asked for, the variable's.
/// A variable that is not there is `STATUS_VARIABLE_NOT_FOUND`; other
/// UEFI firmware statuses are mapped per `crate::lib::hal::variables` (WDK
/// `ExGetFirmwareEnvironmentVariable` / UEFI status mapping).
///
/// When firmware does not return attributes, `*attributes` receives the
/// sentinel `0xDEADBEEF` (driver-observed; see `doc/BUGS.md`).
///
/// # Safety
/// `name` is a terminated string; `vendor_guid` is readable;
/// `value_length` is readable and writable, and `value` writable for
/// as many bytes as it says; `attributes` is null or writable.
pub(crate) unsafe extern "C" fn NtGetEnvironmentVariableEx(
    name: *const u16,
    vendor_guid: *const Guid,
    value: *mut c_void,
    value_length: *mut u32,
    attributes: *mut u32,
) -> NTSTATUS {
    if !crate::kcore::thread::previous_mode().is_kernel() {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if !has_firmware() {
        return STATUS_NOT_IMPLEMENTED;
    }
    // SAFETY: `name` is a NUL-terminated UTF-16 string per `NtGetEnvironmentVariableEx`'s contract.
    let name = unsafe { name_of(name) };
    // SAFETY: `vendor_guid` is readable per `NtGetEnvironmentVariableEx`'s contract.
    let guid = unsafe { vendor_guid.read_unaligned() };
    // SAFETY: `value_length` is readable per `NtGetEnvironmentVariableEx`'s contract.
    let room = unsafe { value_length.read_unaligned() } as usize;
    if room != 0 && value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Always pass a kernel-space buffer to firmware so UEFI runs against
    // non-paged kernel memory under `SYSTEM_CR3`.
    let mut kbuf: Vec<u8> = Vec::new();
    if room != 0 {
        if kbuf.try_reserve_exact(room).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        kbuf.resize(room, 0);
    }
    let dst = if room == 0 {
        core::ptr::null_mut()
    } else {
        kbuf.as_mut_ptr().cast()
    };
    // SAFETY: `kbuf` is a non-paged kernel buffer writable for `room` bytes (or null when `room == 0`).
    let (status, size, found) = unsafe { get(&name, &guid, dst, room) };
    if status == 0 && size != 0 {
        let to_copy = size.min(room);
        // SAFETY: `to_copy <= room` and `value` is writable for `room` bytes per `NtGetEnvironmentVariableEx`'s contract.
        unsafe { core::ptr::copy_nonoverlapping(kbuf.as_ptr(), value.cast(), to_copy) };
    }
    let size_u32 = u32::try_from(size).unwrap_or(u32::MAX);
    // SAFETY: `value_length` is writable per `NtGetEnvironmentVariableEx`'s contract.
    unsafe { value_length.write_unaligned(size_u32) };
    if !attributes.is_null() {
        // SAFETY: `attributes` is non-null and writable per `NtGetEnvironmentVariableEx`'s contract.
        unsafe { attributes.write_unaligned(found.unwrap_or(0xDEAD_BEEF)) };
    }
    if status == u64::MAX {
        return STATUS_NOT_IMPLEMENTED;
    }
    rules::nt_status(status)
}

/// `NtQueryEnvironmentVariableInfoEx`: how much room the firmware has
/// for variables of the given attributes (`QueryVariableInfo`): in
/// all, left, and for one variable. The attributes must say
/// non-volatile (`STATUS_INVALID_PARAMETER`); Windows adds the two
/// access bits. Firmware older than UEFI 2.0 has no such service:
/// `STATUS_NOT_IMPLEMENTED`.
///
/// # Safety
/// The three pointers are writable.
pub(crate) unsafe extern "C" fn NtQueryEnvironmentVariableInfoEx(
    attributes: u32,
    maximum_storage: *mut u64,
    remaining_storage: *mut u64,
    maximum_variable_size: *mut u64,
) -> NTSTATUS {
    if !crate::kcore::thread::previous_mode().is_kernel() {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if !has_firmware() {
        return STATUS_NOT_IMPLEMENTED;
    }
    if attributes & rules::VARIABLE_NON_VOLATILE == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(query_info) = runtime_services().query_variable_info else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let attributes =
        attributes | rules::VARIABLE_BOOTSERVICE_ACCESS | rules::VARIABLE_RUNTIME_ACCESS;
    let mut k_max_storage = 0u64;
    let mut k_rem_storage = 0u64;
    let mut k_max_var = 0u64;
    // SAFETY: the firmware's own routine, of that signature; pointers are
    // kernel-stack locals so UEFI runs against non-paged kernel memory under `SYSTEM_CR3`.
    let st = rules::nt_status(call(|| unsafe {
        query_info(
            attributes,
            &raw mut k_max_storage,
            &raw mut k_rem_storage,
            &raw mut k_max_var,
        )
    }));
    if nk_ntabi::status::nt_success(st) {
        // SAFETY: `maximum_storage` is writable per `NtQueryEnvironmentVariableInfoEx`'s contract.
        unsafe { maximum_storage.write_unaligned(k_max_storage) };
        // SAFETY: `remaining_storage` is writable per `NtQueryEnvironmentVariableInfoEx`'s contract.
        unsafe { remaining_storage.write_unaligned(k_rem_storage) };
        // SAFETY: `maximum_variable_size` is writable per `NtQueryEnvironmentVariableInfoEx`'s contract.
        unsafe { maximum_variable_size.write_unaligned(k_max_var) };
    }
    st
}

/// `HalEnumerateEnvironmentVariablesEx`: every firmware variable, as
/// a list of `VARIABLE_NAME` (class 1) or `VARIABLE_NAME_AND_VALUE`
/// (class 2) in `buffer`, which must start at a multiple of four.
/// `buffer_length` is the buffer's size and is given the bytes used,
/// or with `STATUS_BUFFER_TOO_SMALL` the bytes needed
/// (`crate::lib::hal::variables`, `VARIABLE_NAME` / `VARIABLE_NAME_AND_VALUE`
/// layout).
///
/// The list is built in memory of the kernel's and copied out, so the
/// bytes between entries keep the caller's values, as on Windows.
/// Without memory for that copy the call fails with
/// `STATUS_INSUFFICIENT_RESOURCES`, which is NK's own.
///
/// # Safety
/// `buffer_length` is readable and writable, and `buffer` readable
/// and writable for as many bytes as it says.
pub(crate) unsafe extern "C" fn HalEnumerateEnvironmentVariablesEx(
    information_class: u32,
    buffer: *mut u8,
    buffer_length: *mut u32,
) -> NTSTATUS {
    let rt = runtime_services();
    let (Some(next), Some(_)) = (rt.get_next_variable_name, rt.get_variable) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    if !matches!(information_class, rules::CLASS_NAMES | rules::CLASS_VALUES)
        || !buffer.addr().is_multiple_of(4)
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `buffer_length` is readable per `HalEnumerateEnvironmentVariablesEx`'s contract.
    let length = unsafe { buffer_length.read_unaligned() } as usize;
    let mut copy: Vec<u8> = Vec::new();
    if copy.try_reserve_exact(length).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if length != 0 {
        copy.resize(length, 0);
        // SAFETY: `buffer` is readable for `length` bytes per `HalEnumerateEnvironmentVariablesEx`'s contract,
        // and `copy` is a distinct newly allocated kernel `Vec` of `length` bytes.
        unsafe { core::ptr::copy_nonoverlapping(buffer.cast_const(), copy.as_mut_ptr(), length) };
    }
    let (status, used) = rules::enumerate(&mut Firmware { next }, information_class, &mut copy);
    if length != 0 {
        // SAFETY: `buffer` is writable for `length` bytes per `HalEnumerateEnvironmentVariablesEx`'s contract,
        // and `copy` is a distinct kernel `Vec` of `length` bytes.
        unsafe { core::ptr::copy_nonoverlapping(copy.as_ptr(), buffer, length) };
    }
    // SAFETY: `buffer_length` is writable per `HalEnumerateEnvironmentVariablesEx`'s contract.
    unsafe { buffer_length.write_unaligned(used) };
    status
}

/// `HalSetEnvironmentVariableEx`: write the firmware variable `name`
/// of vendor `vendor_guid`, or with no value delete it. The attributes
/// must say non-volatile (`STATUS_INVALID_PARAMETER`); Windows adds
/// the two access bits. Unless `EFI_VARIABLE_APPEND_WRITE` is set, the
/// variable is deleted first before writing a non-empty value (per UEFI
/// `SetVariable` semantics; unmeasured kernel-only edge cases in
/// `doc/BUGS.md`).
/// With no value the status is the deletion's
/// (`STATUS_VARIABLE_NOT_FOUND` if there was none), or
/// `STATUS_INVALID_PARAMETER` if appending was asked for.
///
/// # Safety
/// `name` is a terminated string; `vendor_guid` is readable; `value`
/// is readable for `value_length` bytes.
pub(crate) unsafe extern "C" fn HalSetEnvironmentVariableEx(
    name: *const u16,
    vendor_guid: *const Guid,
    value: *const c_void,
    value_length: u32,
    attributes: u32,
) -> NTSTATUS {
    if !has_firmware() {
        return STATUS_NOT_IMPLEMENTED;
    }
    if attributes & rules::VARIABLE_NON_VOLATILE == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let attributes =
        attributes | rules::VARIABLE_BOOTSERVICE_ACCESS | rules::VARIABLE_RUNTIME_ACCESS;
    // SAFETY: `name` is a NUL-terminated UTF-16 string per `HalSetEnvironmentVariableEx`'s contract.
    let name = unsafe { name_of(name) };
    // SAFETY: `vendor_guid` is readable per `HalSetEnvironmentVariableEx`'s contract.
    let guid = unsafe { vendor_guid.read_unaligned() };
    let mut status = if attributes & rules::VARIABLE_APPEND_WRITE == 0 {
        // SAFETY: deleting passes zero length with a null pointer.
        unsafe { set(&name, &guid, 0, 0, core::ptr::null()) }
    } else {
        STATUS_INVALID_PARAMETER
    };
    if value_length != 0 {
        // SAFETY: `value` is readable for `value_length` bytes per `HalSetEnvironmentVariableEx`'s contract.
        status = unsafe { set(&name, &guid, attributes, value_length as usize, value) };
    }
    status
}
