//! WDK driver DDI exports extracted from `kernel/security/descriptor.rs`.

#![allow(non_snake_case)]

use super::super::Copies;
use super::super::descriptor::*;
use crate::memory::pool;
use core::ffi::c_void;
use nk_ntabi::ob::GENERIC_MAPPING;
use nk_ntabi::se::SECURITY_SUBJECT_CONTEXT;
use nk_ntabi::status::*;

/// [`SeAssignSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seassignsecurity):
/// assign a new security descriptor for a newly created object.
///
/// # Safety
/// `parent` and `explicit` are null or security descriptors whose
/// parts are where they say; `new` is writable; `subject` is a
/// captured subject context; `mapping` points to a mapping.
#[deprecated(
    note = "NT export shim; interior code must call `security::descriptor::assign_security_raw`"
)]
pub(crate) unsafe extern "C" fn SeAssignSecurity(
    parent: *mut c_void,
    explicit: *mut c_void,
    new: *mut *mut c_void,
    is_directory: u8,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    mapping: *const GENERIC_MAPPING,
    _pool_type: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { assign_security_raw(parent, explicit, new, is_directory != 0, subject, mapping) }
}

/// [`SeDeassignSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-sedeassignsecurity):
/// free a descriptor [`SeAssignSecurity`] made, and forget it.
///
/// # Safety
/// `descriptor` points to null or to a descriptor from this module
/// that was not freed since.
pub(crate) unsafe extern "C" fn SeDeassignSecurity(descriptor: *mut *mut c_void) -> NTSTATUS {
    // SAFETY: caller guarantees `descriptor` points to a readable pointer slot.
    let block = unsafe { descriptor.read_unaligned() };
    // SAFETY: caller guarantees `*descriptor` is null or was allocated by `SeAssignSecurity` and not freed.
    drop(unsafe { pool::PoolBlock::adopt(block.cast()) });
    // SAFETY: caller guarantees `descriptor` is writable.
    unsafe { descriptor.write_unaligned(core::ptr::null_mut()) };
    STATUS_SUCCESS
}

/// [`SeQuerySecurityDescriptorInfo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysecuritydescriptorinfo):
/// copy the parts of an object's descriptor that `information` names
/// into the caller's buffer, self-relative. `*length` receives the
/// length that takes either way; a buffer too short gets nothing
/// (`STATUS_BUFFER_TOO_SMALL`). An object with no descriptor yields an
/// empty one.
///
/// # Safety
/// `information` and `length` point to a 32-bit value each; `out` is
/// writable for `*length` bytes; `object` points to null or to a
/// security descriptor whose parts are where it says.
#[deprecated(
    note = "NT export shim; interior code must call `security::descriptor::query_parts_raw`"
)]
pub(crate) unsafe extern "C" fn SeQuerySecurityDescriptorInfo(
    information: *const u32,
    out: *mut u8,
    length: *mut u32,
    object: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `object` points to a readable descriptor pointer.
    let raw_obj = unsafe { object.read_unaligned() };
    let object = if raw_obj.is_null() {
        None
    } else {
        // SAFETY: caller guarantees non-null `*object` points to a valid security descriptor.
        match unsafe { Copies::try_of_selected(raw_obj.cast(), Copies::ALL_PARTS) } {
            Ok(object) => Some(object),
            Err(status) => return status.as_raw(),
        }
    };
    let parts = object.as_ref().map(Copies::parts);
    // SAFETY: `information`, `out`, and `length` satisfy the caller's contract.
    unsafe { query_parts_raw(parts.as_ref(), information, out, length) }
}

/// [`SeSetSecurityDescriptorInfo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetsecuritydescriptorinfo):
/// replace the parts of an object's descriptor that `information`
/// names with those of `modification`, by the rules of
/// `crate::lib::security::descriptor`.
///
/// # Safety
/// `information` points to a 32-bit value; `modification` is a
/// security descriptor whose parts are where it says;
/// `object_descriptor` points to null or to the object's
/// self-relative descriptor; `mapping` points to a mapping.
#[deprecated(
    note = "NT export shim; interior code must call `security::descriptor::set_security_info_raw`"
)]
pub(crate) unsafe extern "C" fn SeSetSecurityDescriptorInfo(
    _object: *mut c_void,
    information: *const u32,
    modification: *mut c_void,
    object_descriptor: *mut *mut c_void,
    _pool_type: u32,
    mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_security_info_raw(information, modification, object_descriptor, mapping) }
}

/// [`SeSetSecurityDescriptorInfoEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetsecuritydescriptorinfoex):
/// update parts of `*object_descriptor` (auto-inherit flags accepted).
///
/// # Safety
/// Same as [`SeSetSecurityDescriptorInfo`].
pub(crate) unsafe extern "C" fn SeSetSecurityDescriptorInfoEx(
    _object: *mut c_void,
    information: *const u32,
    modification: *mut c_void,
    object_descriptor: *mut *mut c_void,
    _auto_inherit_flags: u32,
    _pool_type: u32,
    mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_security_info_raw(information, modification, object_descriptor, mapping) }
}

/// [`SeValidSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-sevalidsecuritydescriptor):
/// validate that `sd` is a well-formed self-relative security descriptor
/// fitting completely within `length` bytes, with a non-zero owner and group.
///
/// # Safety
/// `sd` is readable for `length` bytes when non-null.
#[deprecated(
    note = "NT export shim; interior code must call `security::descriptor::valid_self_relative_sd`"
)]
pub(crate) unsafe extern "C" fn SeValidSecurityDescriptor(length: u32, sd: *const c_void) -> u8 {
    if sd.is_null() || length < 20 {
        return 0;
    }
    // SAFETY: per the contract, `sd` is readable for `length` bytes.
    let Some(bytes) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(sd.cast::<u8>(), length as usize) })
    else {
        return 0;
    };
    u8::from(valid_self_relative_sd(bytes))
}

/// `SeAdjustObjectSecurity`: returns `STATUS_NOT_IMPLEMENTED` (matching Windows
/// 10 `ntoskrnl.exe` verbatim).
pub(crate) extern "C" fn SeAdjustObjectSecurity() -> NTSTATUS {
    STATUS_NOT_IMPLEMENTED
}

/// `SeCheckForCriticalAceRemoval`: check whether replacing `old_sd` with
/// `new_sd` removes a system-critical ACE. Writes `*critical_ace_removed = 0`.
///
/// # Safety
/// `critical_ace_removed` is null or writable.
pub(crate) unsafe extern "C" fn SeCheckForCriticalAceRemoval(
    _old_sd: *const c_void,
    _new_sd: *const c_void,
    _information: u32,
    critical_ace_removed: *mut u8,
) {
    if !critical_ace_removed.is_null() {
        // SAFETY: per the contract.
        unsafe { critical_ace_removed.write_unaligned(0) };
    }
}

/// `SeComputeAutoInheritByObjectType`: compute `SEF_*` auto-inherit flags from
/// the parent and explicit descriptors' control bits.
///
/// # Safety
/// `parent_sd` and `explicit_sd` are null or valid security descriptors.
pub(crate) unsafe extern "C" fn SeComputeAutoInheritByObjectType(
    _object_type: *const c_void,
    explicit_sd: *const c_void,
    parent_sd: *const c_void,
) -> u32 {
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const SE_SACL_PROTECTED: u16 = 0x2000;
    const SEF_DACL_AUTO_INHERIT: u32 = 0x0001;
    const SEF_SACL_AUTO_INHERIT: u32 = 0x0002;
    if parent_sd.is_null() {
        return 0;
    }
    let mut flags = SEF_DACL_AUTO_INHERIT | SEF_SACL_AUTO_INHERIT;
    if !explicit_sd.is_null() {
        // SAFETY: per the contract, `Control` sits at offset +2 of any SD.
        let control = unsafe {
            explicit_sd
                .cast::<u8>()
                .wrapping_add(2)
                .cast::<u16>()
                .read_unaligned()
        };
        if control & SE_DACL_PROTECTED != 0 {
            flags &= !SEF_DACL_AUTO_INHERIT;
        }
        if control & SE_SACL_PROTECTED != 0 {
            flags &= !SEF_SACL_AUTO_INHERIT;
        }
    }
    flags
}
