//! The security descriptor of an object a driver keeps: made for a new
//! object, read part by part, and changed.
//!
//! The rules are `nk_security::assign` and `nk_security::descriptor`. A descriptor
//! these routines hand out is one self-relative pool block, the
//! caller's to keep and to free (`SeDeassignSecurity`, `ExFreePool`),
//! as [SeAssignSecurity] documents. Nothing here knows the object
//! manager's own store of descriptors (`ob::security`): a file system
//! that wants its descriptor shared and counted hands the block to
//! that store itself.
//!
//! [SeAssignSecurity]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seassignsecurity

use super::access::mapping_of_ref;
use super::{Copies, token};
use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::ob::GENERIC_MAPPING;
use nk_ntabi::se::SECURITY_SUBJECT_CONTEXT;
use nk_ntabi::status::*;
use nk_security::assign::{AssignError, Creation, assign_security};
use nk_security::descriptor::{SetError, query_security, set_security};

/// Pool tag of the descriptors handed out, Windows' own (`SeSd`).
const TAG: u32 = u32::from_le_bytes(*b"SeSd");

/// `bytes` in a pool block of their own; null without memory.
fn block(bytes: &[u8]) -> *mut c_void {
    let Ok(mut block) = pool::PoolBlock::try_alloc(bytes.len(), TAG) else {
        return core::ptr::null_mut();
    };
    // SAFETY: a fresh block of that many bytes.
    unsafe {
        block
            .as_mut_ptr()
            .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
    };
    block.into_raw().cast()
}

/// [`SeAssignSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seassignsecurity):
/// the security descriptor of a new object, from its parent's, the one
/// its creator supplied and the creator's token, by the rules of
/// `nk_security::assign`. The creator is the captured subject: its client
/// token if it has one, else its primary token.
///
/// Windows lets a creator whose previous mode is kernel mode name any
/// owner and supply a SACL without the privilege. Every thread NK runs
/// is such a creator.
///
/// The pool type is not looked at, as on Windows.
///
/// # Safety
/// `parent` and `explicit` are null or security descriptors whose
/// parts are where they say; `new` is writable; `subject` is a
/// captured subject context; `mapping` points to a mapping.
/// Assign a new self-relative security descriptor from `parent`, `explicit`,
/// `subject`, and `mapping`, writing the pool block into `*new`.
///
/// # Safety
/// `parent` and `explicit` are null or valid security descriptors; `new` is
/// writable; `subject` is a captured subject context; `mapping` is null or
/// points to a `GENERIC_MAPPING`.
pub(crate) unsafe fn assign_security_raw(
    parent: *mut c_void,
    explicit: *mut c_void,
    new: *mut *mut c_void,
    is_directory: bool,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    // SAFETY: caller guarantees `new` is writable.
    unsafe { new.write_unaligned(core::ptr::null_mut()) };
    let parent = if parent.is_null() {
        None
    } else {
        // SAFETY: caller guarantees non-null `parent` points to a valid security descriptor.
        match unsafe { Copies::try_of_selected(parent.cast(), Copies::ALL_PARTS) } {
            Ok(parent) => Some(parent),
            Err(status) => return status,
        }
    };
    let explicit = if explicit.is_null() {
        None
    } else {
        // SAFETY: caller guarantees non-null `explicit` points to a valid security descriptor.
        match unsafe { Copies::try_of_selected(explicit.cast(), Copies::ALL_PARTS) } {
            Ok(explicit) => Some(explicit),
            Err(status) => return status,
        }
    };
    // SAFETY: caller guarantees `subject` is a captured subject context.
    let Some(snap) = unsafe { token::effective_body(subject) }.map(token::TokenBody::snapshot)
    else {
        return STATUS_NO_TOKEN;
    };
    let mapping = if mapping.is_null() {
        nk_security::access::GenericMapping {
            read: 0,
            write: 0,
            execute: 0,
            all: 0,
        }
    } else {
        // SAFETY: caller guarantees non-null `mapping` points to a readable `GENERIC_MAPPING`.
        mapping_of_ref(&unsafe { mapping.read_unaligned() })
    };
    let assigned = assign_security(&Creation {
        parent: parent.as_ref().map(Copies::parts).as_ref(),
        explicit: explicit.as_ref().map(Copies::parts).as_ref(),
        token: &snap,
        is_directory,
        mapping,
        kernel_mode: crate::kcore::thread::previous_mode().is_kernel(),
    });
    match assigned {
        Ok(descriptor) => {
            let block = block(&descriptor);
            if block.is_null() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            // SAFETY: caller guarantees `new` is writable.
            unsafe { new.write_unaligned(block) };
            STATUS_SUCCESS
        }
        Err(AssignError::InvalidOwner) => STATUS_INVALID_OWNER,
        Err(AssignError::PrivilegeNotHeld) => STATUS_PRIVILEGE_NOT_HELD,
        Err(AssignError::InvalidAcl) => STATUS_INVALID_ACL,
    }
}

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

/// Copy the requested `information` parts of `parts` into `*out`/`*length`,
/// self-relative, following the `SeQuerySecurityDescriptorInfo` /
/// `OB_SECURITY_METHOD` (`QUERY_SECURITY_DESCRIPTOR`) output contract.
///
/// # Safety
/// `information` and `length` point to a 32-bit value each; `out` is writable
/// for `*length` bytes.
pub(crate) unsafe fn query_parts_raw(
    parts: Option<&nk_security::Parts<'_>>,
    information: *const u32,
    out: *mut u8,
    length: *mut u32,
) -> NTSTATUS {
    // SAFETY: caller guarantees `length` points to a readable `u32`.
    let room = unsafe { length.read_unaligned() } as usize;
    let mut answer = Vec::new();
    if answer.try_reserve_exact(room).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    answer.resize(room, 0);
    // SAFETY: caller guarantees `information` points to a readable `u32`.
    let info = unsafe { information.read_unaligned() };
    let written = query_security(parts, info, &mut answer);
    match written {
        Ok(used) => {
            // SAFETY: caller guarantees `out` is writable for `*length` (`>= used`) bytes.
            unsafe { out.copy_from_nonoverlapping(answer.as_ptr(), used) };
            let used_u32 = u32::try_from(used).unwrap_or(u32::MAX);
            // SAFETY: caller guarantees `length` is writable.
            unsafe { length.write_unaligned(used_u32) };
            STATUS_SUCCESS
        }
        Err(needed) => {
            let needed_u32 = u32::try_from(needed).unwrap_or(u32::MAX);
            // SAFETY: caller guarantees `length` is writable.
            unsafe { length.write_unaligned(needed_u32) };
            STATUS_BUFFER_TOO_SMALL
        }
    }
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
            Err(status) => return status,
        }
    };
    let parts = object.as_ref().map(Copies::parts);
    // SAFETY: `information`, `out`, and `length` satisfy the caller's contract.
    unsafe { query_parts_raw(parts.as_ref(), information, out, length) }
}

/// [`SeSetSecurityDescriptorInfo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetsecuritydescriptorinfo):
/// replace the parts of an object's descriptor that `information`
/// names with those of `modification`, by the rules of
/// `nk_security::descriptor`. The object's new descriptor is a pool block
/// `*object_descriptor` is made to name; the one it had is the
/// caller's to free.
///
/// A new owner must be one the calling thread's subject may make an
/// owner (`Token::valid_owner`), whatever the thread's previous mode:
/// Windows makes no exception for kernel mode here. The object and the
/// pool type are not looked at.
///
/// # Safety
/// `information` points to a 32-bit value; `modification` is a
/// security descriptor whose parts are where it says;
/// `object_descriptor` points to null or to the object's
/// self-relative descriptor; `mapping` points to a mapping.
/// Replace the `information` parts of `*object_descriptor` with `modification`.
///
/// # Safety
/// `information` points to a readable `u32`; `modification` is a valid security
/// descriptor; `object_descriptor` points to null or a self-relative descriptor;
/// `mapping` is null or points to a readable `GENERIC_MAPPING`.
pub(crate) unsafe fn set_security_info_raw(
    information: *const u32,
    modification: *mut c_void,
    object_descriptor: *mut *mut c_void,
    mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    // SAFETY: caller guarantees `object_descriptor` points to a readable descriptor pointer.
    let old = unsafe { object_descriptor.read_unaligned() };
    if old.is_null() {
        return STATUS_NO_SECURITY_ON_OBJECT;
    }
    // SAFETY: caller guarantees `information` points to a readable `u32`.
    let information = unsafe { information.read_unaligned() };
    // SAFETY: caller guarantees `*object_descriptor` is a valid SD header; `Control` is at +2.
    let control = unsafe {
        old.cast::<u8>()
            .wrapping_add(2)
            .cast::<u16>()
            .read_unaligned()
    };
    if (control & nk_security::SE_SELF_RELATIVE) == 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    // SAFETY: caller guarantees `*object_descriptor` is a valid security descriptor.
    let old = match unsafe { Copies::try_of_selected(old.cast(), Copies::ALL_PARTS) } {
        Ok(c) => c,
        Err(STATUS_INSUFFICIENT_RESOURCES) => return STATUS_INSUFFICIENT_RESOURCES,
        Err(_) => return STATUS_BAD_DESCRIPTOR_FORMAT,
    };
    // SAFETY: caller guarantees `modification` is a valid security descriptor.
    let new = match unsafe { Copies::try_of_selected(modification.cast(), information) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    // The owner's validity is the caller's subject's to give.
    if information & nk_security::OWNER_SECURITY_INFORMATION != 0
        && let Some(owner) = new.parts().owner()
    {
        let valid = token::snapshot_current_effective().is_some_and(|t| t.valid_owner(owner));
        if !valid {
            return STATUS_INVALID_OWNER;
        }
    }
    let old = old.parts();
    let mut current = Vec::new();
    if current.try_reserve_exact(old.relative_length()).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    current.resize(old.relative_length(), 0);
    let written = old.write_relative(&mut current);
    debug_assert_eq!(written, Ok(current.len()));
    let mapping = if mapping.is_null() {
        nk_security::access::GenericMapping {
            read: 0,
            write: 0,
            execute: 0,
            all: 0,
        }
    } else {
        // SAFETY: caller guarantees non-null `mapping` points to a readable `GENERIC_MAPPING`.
        mapping_of_ref(&unsafe { mapping.read_unaligned() })
    };
    match set_security(Some(&current), &new.parts(), information, &mapping) {
        Ok(descriptor) => {
            let block = block(&descriptor);
            if block.is_null() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            // SAFETY: caller guarantees `object_descriptor` is writable.
            unsafe { object_descriptor.write_unaligned(block) };
            STATUS_SUCCESS
        }
        Err(SetError::NoSecurityOnObject) => STATUS_NO_SECURITY_ON_OBJECT,
        Err(SetError::BadDescriptorFormat) => STATUS_BAD_DESCRIPTOR_FORMAT,
        Err(SetError::InvalidOwner) => STATUS_INVALID_OWNER,
        Err(SetError::InvalidPrimaryGroup) => STATUS_INVALID_PRIMARY_GROUP,
        Err(SetError::InvalidAcl) => STATUS_INVALID_ACL,
        Err(SetError::NoMemory) => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// [`SeSetSecurityDescriptorInfo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetsecuritydescriptorinfo):
/// replace the parts of an object's descriptor that `information`
/// names with those of `modification`, by the rules of
/// `nk_security::descriptor`.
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

/// Validate that `bytes` is a well-formed self-relative security descriptor
/// with non-zero Owner and Group SIDs fitting within `bytes`.
pub(crate) fn valid_self_relative_sd(bytes: crate::foreign::ForeignSlice<'_, u8>) -> bool {
    use nk_pod::ByteSource;
    if bytes.len() < 20 {
        return false;
    }
    if bytes.get_u8(0) != Some(nk_security::SECURITY_DESCRIPTOR_REVISION) {
        return false;
    }
    let Some(control) = bytes.get_u16_le(2) else {
        return false;
    };
    if control & nk_security::SE_SELF_RELATIVE == 0 {
        return false;
    }
    let (Some(owner_off), Some(group_off), Some(sacl_off), Some(dacl_off)) = (
        bytes.get_u32_le(4).map(|v| v as usize),
        bytes.get_u32_le(8).map(|v| v as usize),
        bytes.get_u32_le(12).map(|v| v as usize),
        bytes.get_u32_le(16).map(|v| v as usize),
    ) else {
        return false;
    };
    if owner_off == 0 || group_off == 0 {
        return false;
    }
    let valid_sid = |off: usize| -> bool {
        if off < 20 || off & 3 != 0 || off + 8 > bytes.len() {
            return false;
        }
        let Some(rev) = bytes.get_u8(off) else {
            return false;
        };
        let Some(sub_count) = bytes.get_u8(off + 1).map(usize::from) else {
            return false;
        };
        rev == 1 && sub_count <= 15 && off + 8 + sub_count * 4 <= bytes.len()
    };
    let valid_acl = |off: usize| -> bool {
        if off == 0 {
            return true;
        }
        if off < 20 || off & 3 != 0 || off + 8 > bytes.len() {
            return false;
        }
        let Some(rev) = bytes.get_u8(off) else {
            return false;
        };
        let Some(acl_size) = bytes.get_u16_le(off + 2).map(usize::from) else {
            return false;
        };
        let Some(ace_count) = bytes.get_u16_le(off + 4).map(usize::from) else {
            return false;
        };
        if !(rev == 2 || rev == 4) || acl_size < 8 || off + acl_size > bytes.len() {
            return false;
        }
        let mut pos = 8usize;
        for _ in 0..ace_count {
            if pos + 4 > acl_size {
                return false;
            }
            let Some(ace_size) = bytes.get_u16_le(off + pos + 2).map(usize::from) else {
                return false;
            };
            if ace_size < 4 || pos + ace_size > acl_size {
                return false;
            }
            pos += ace_size;
        }
        true
    };
    valid_sid(owner_off) && valid_sid(group_off) && valid_acl(sacl_off) && valid_acl(dacl_off)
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
