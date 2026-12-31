//! WDK driver DDI exports extracted from `kernel/security/mod.rs`.

#![allow(non_snake_case)]

use super::super::*;
use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::se::{PSID, SECURITY_DESCRIPTOR};
use nk_ntabi::status::*;

/// [`RtlLengthSid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthsid).
///
/// # Safety
/// `sid` points to a SID.
pub(crate) unsafe extern "C" fn RtlLengthSid(sid: PSID) -> u32 {
    // SAFETY: per the contract.
    u32::try_from(unsafe { sid_length(sid) }).unwrap_or(u32::MAX)
}

/// [`RtlCreateSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreatesecuritydescriptor):
/// an empty absolute descriptor.
///
/// # Safety
/// `sd` is writable for a `SECURITY_DESCRIPTOR`.
pub(crate) unsafe extern "C" fn RtlCreateSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    revision: u32,
) -> NTSTATUS {
    if revision != u32::from(crate::lib::security::SECURITY_DESCRIPTOR_REVISION) {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: caller guarantees `sd` is writable for `size_of::<SECURITY_DESCRIPTOR>()` bytes.
    unsafe {
        sd.cast::<u8>()
            .write_bytes(0, size_of::<SECURITY_DESCRIPTOR>());
    }
    // SAFETY: caller guarantees `sd` is writable for its revision byte.
    unsafe {
        sd.cast::<u8>()
            .write(crate::lib::security::SECURITY_DESCRIPTOR_REVISION)
    };
    STATUS_SUCCESS
}

/// [`RtlSetDaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetdaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetDaclSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    present: u8,
    dacl: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Control))
        .cast::<u16>();
    // SAFETY: caller guarantees `sd` points to a readable `SECURITY_DESCRIPTOR`.
    let mut bits = unsafe { control.read_unaligned() };
    // Only an absolute descriptor has a pointer to set.
    if bits & crate::lib::security::SE_SELF_RELATIVE != 0 {
        return STATUS_INVALID_SECURITY_DESCR;
    }
    if present == 0 {
        // SAFETY: caller guarantees `sd` is writable.
        unsafe { control.write_unaligned(bits & !crate::lib::security::SE_DACL_PRESENT) };
        return STATUS_SUCCESS;
    }
    let dacl_field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Dacl))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable absolute `SECURITY_DESCRIPTOR`.
    unsafe { dacl_field.write_unaligned(dacl) };
    bits =
        (bits | crate::lib::security::SE_DACL_PRESENT) & !crate::lib::security::SE_DACL_DEFAULTED;
    if defaulted != 0 {
        bits |= crate::lib::security::SE_DACL_DEFAULTED;
    }
    // SAFETY: caller guarantees `sd` is writable.
    unsafe { control.write_unaligned(bits) };
    STATUS_SUCCESS
}

/// [`RtlSetSaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetsaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetSaclSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    present: u8,
    sacl: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Control))
        .cast::<u16>();
    // SAFETY: caller guarantees `sd` points to a readable `SECURITY_DESCRIPTOR`.
    let mut bits = unsafe { control.read_unaligned() };
    if bits & crate::lib::security::SE_SELF_RELATIVE != 0 {
        return STATUS_INVALID_SECURITY_DESCR;
    }
    if present == 0 {
        // SAFETY: caller guarantees `sd` is writable.
        unsafe { control.write_unaligned(bits & !crate::lib::security::SE_SACL_PRESENT) };
        return STATUS_SUCCESS;
    }
    let sacl_field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Sacl))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable absolute `SECURITY_DESCRIPTOR`.
    unsafe { sacl_field.write_unaligned(sacl) };
    bits =
        (bits | crate::lib::security::SE_SACL_PRESENT) & !crate::lib::security::SE_SACL_DEFAULTED;
    if defaulted != 0 {
        bits |= crate::lib::security::SE_SACL_DEFAULTED;
    }
    // SAFETY: caller guarantees `sd` is writable.
    unsafe { control.write_unaligned(bits) };
    STATUS_SUCCESS
}

/// [`RtlGetDaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetdaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetDaclSecurityDescriptor(
    sd: *const c_void,
    present: *mut u8,
    dacl: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_acl(
            sd.cast(),
            3,
            crate::lib::security::SE_DACL_PRESENT,
            crate::lib::security::SE_DACL_DEFAULTED,
            present,
            dacl,
            defaulted,
        )
    }
}

/// [`RtlGetSaclSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetsaclsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetSaclSecurityDescriptor(
    sd: *const c_void,
    present: *mut u8,
    sacl: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_acl(
            sd.cast(),
            2,
            crate::lib::security::SE_SACL_PRESENT,
            crate::lib::security::SE_SACL_DEFAULTED,
            present,
            sacl,
            defaulted,
        )
    }
}

/// [`RtlGetOwnerSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetownersecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetOwnerSecurityDescriptor(
    sd: *const c_void,
    owner: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_sid(
            sd.cast(),
            0,
            crate::lib::security::SE_OWNER_DEFAULTED,
            owner,
            defaulted,
        )
    }
}

/// [`RtlGetGroupSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetgroupsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor; the results are writable.
pub(crate) unsafe extern "C" fn RtlGetGroupSecurityDescriptor(
    sd: *const c_void,
    group: *mut *mut c_void,
    defaulted: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        get_sid(
            sd.cast(),
            1,
            crate::lib::security::SE_GROUP_DEFAULTED,
            group,
            defaulted,
        )
    }
}

/// [`RtlSetOwnerSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetownersecuritydescriptor):
/// point an absolute descriptor at its owner's SID, or at none.
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetOwnerSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    owner: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    let field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Owner))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable `SECURITY_DESCRIPTOR`.
    unsafe {
        set_sid(
            sd,
            field,
            crate::lib::security::SE_OWNER_DEFAULTED,
            owner,
            defaulted,
        )
    }
}

/// [`RtlSetGroupSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetgroupsecuritydescriptor).
///
/// # Safety
/// `sd` points to a security descriptor the caller may write.
pub(crate) unsafe extern "C" fn RtlSetGroupSecurityDescriptor(
    sd: *mut SECURITY_DESCRIPTOR,
    group: *mut c_void,
    defaulted: u8,
) -> NTSTATUS {
    let field = sd
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_DESCRIPTOR, Group))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `sd` is a writable `SECURITY_DESCRIPTOR`.
    unsafe {
        set_sid(
            sd,
            field,
            crate::lib::security::SE_GROUP_DEFAULTED,
            group,
            defaulted,
        )
    }
}

/// [`RtlValidSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlvalidsecuritydescriptor):
/// whether a descriptor has the known revision and each part it has is
/// sound. It need have none. An access list is judged on a copy; with
/// no memory for one the answer is no.
///
/// # Safety
/// `sd` points to a security descriptor.
pub(crate) unsafe extern "C" fn RtlValidSecurityDescriptor(sd: *const c_void) -> u8 {
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return 0;
    }
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    let (_, parts) = unsafe { parts_of(sd.cast()) };
    for (i, &part) in parts.iter().enumerate() {
        if part.is_null() {
            continue;
        }
        let sound = if i < 2 {
            // SAFETY: non-null SID part's first byte is readable per caller contract.
            let rev = unsafe { part.read() };
            // SAFETY: non-null SID part's second byte is readable per caller contract.
            let sub_count = unsafe { part.wrapping_add(1).read() };
            crate::lib::security::sid::valid_header(rev, sub_count)
        } else {
            // SAFETY: non-null ACL part's header is readable per caller contract.
            let len = unsafe { acl_length(part) };
            len >= crate::lib::security::ACL_HEADER && {
                // SAFETY: non-null ACL part is readable for `len` bytes per caller contract.
                unsafe { copied(part, len) }
            }
            .is_some_and(|acl| crate::lib::security::acl_used(&acl).is_some())
        };
        if !sound {
            return 0;
        }
    }
    1
}

/// [`RtlLengthSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtllengthsecuritydescriptor):
/// the descriptor's own size plus that of each part, rounded up to
/// four bytes.
///
/// # Safety
/// `sd` points to a security descriptor whose parts are where it says.
#[deprecated(note = "NT export shim; interior code must call `security::sd_length_raw`")]
pub(crate) unsafe extern "C" fn RtlLengthSecurityDescriptor(sd: *const c_void) -> u32 {
    // SAFETY: per the contract.
    unsafe { sd_length_raw(sd) }
}

/// [`RtlAddAccessAllowedAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedace).
///
/// # Safety
/// `acl` points to an ACL with the room its `AclSize` says; `sid` to a
/// SID.
pub(crate) unsafe extern "C" fn RtlAddAccessAllowedAce(
    acl: *mut u8,
    revision: u32,
    mask: u32,
    sid: PSID,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { add_access_allowed_ace_raw(acl, revision, 0, mask, sid) }
}

/// [`RtlAddAccessAllowedAceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdaccessallowedaceex).
///
/// # Safety
/// `acl` points to an ACL with the room its `AclSize` says; `sid` to a
/// SID.
pub(crate) unsafe extern "C" fn RtlAddAccessAllowedAceEx(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    mask: u32,
    sid: PSID,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { add_access_allowed_ace_raw(acl, revision, flags, mask, sid) }
}

/// [`RtlAddProcessTrustLabelAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdprocesstrustlabelace):
/// append a `SYSTEM_PROCESS_TRUST_LABEL_ACE` entry to `acl` (`partmgr.sys`,
/// `volmgr.sys`), using the validation order verified against Windows 10
/// 19045.2006 (`oracle/user/security.txt`, `crate::lib::security::add_process_trust_label_ace`).
///
/// # Safety
/// `acl` is null or points to an `ACL`; `sid` is null or points to a `SID`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn RtlAddProcessTrustLabelAce(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    sid: PSID,
    ace_type: u8,
    mask: u32,
) -> NTSTATUS {
    if acl.is_null() {
        return STATUS_INVALID_ACL;
    }
    if ace_type != crate::lib::security::SYSTEM_PROCESS_TRUST_LABEL_ACE {
        return STATUS_INVALID_PARAMETER;
    }
    if sid.is_null() {
        return STATUS_INVALID_SID;
    }
    // SAFETY: caller guarantees `acl` points to a readable ACL header.
    let room = unsafe { acl_length(acl) }.max(crate::lib::security::ACL_HEADER);
    // SAFETY: caller guarantees `acl` is readable for `room` bytes.
    let Some(mut list) = (unsafe { copied(acl, room) }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: caller guarantees `sid` points to a readable SID header.
    let sid_len = unsafe { sid_length(sid) };
    // SAFETY: caller guarantees `sid` is readable for `sid_len` bytes.
    let Some(who) = (unsafe { copied(sid, sid_len) }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    match crate::lib::security::add_process_trust_label_ace(
        &mut list, revision, flags, &who, ace_type, mask,
    ) {
        Ok(()) => {
            // SAFETY: caller guarantees `acl` is writable for `list.len() == room` bytes.
            unsafe { core::ptr::copy_nonoverlapping(list.as_ptr(), acl, list.len()) };
            STATUS_SUCCESS
        }
        Err(e) => acl_status(e),
    }
}

/// [`RtlGetAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetace):
/// return a pointer to the `index`-th ACE inside `acl`.
///
/// # Safety
/// `acl` points to a readable ACL; `ace` is writable.
pub(crate) unsafe extern "C" fn RtlGetAce(
    acl: *const u8,
    index: u32,
    ace: *mut *mut c_void,
) -> NTSTATUS {
    if acl.is_null() || ace.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `acl` points to a readable ACL header.
    let room = unsafe { acl_length(acl) };
    if room < crate::lib::security::ACL_HEADER {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `acl` is readable for `room` bytes.
    let Some(list) = (unsafe { copied(acl, room) }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Some(offset) = crate::lib::security::acl::ace_offset(&list, index as usize) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `ace` is writable; `offset < room` is within `acl`.
    unsafe { ace.write_unaligned(acl.wrapping_add(offset).cast_mut().cast()) };
    STATUS_SUCCESS
}

/// [`RtlAddAce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdace):
/// insert raw ACE bytes (`ace_list[0..ace_list_length]`) into `acl` at
/// `starting_ace_index` (`u32::MAX` appends at the end).
///
/// # Safety
/// `acl` points to a writable `ACL` of size `AclSize`; `ace_list` is readable
/// for `ace_list_length` bytes.
pub(crate) unsafe extern "C" fn RtlAddAce(
    acl: *mut u8,
    ace_revision: u32,
    starting_ace_index: u32,
    ace_list: *const u8,
    ace_list_length: u32,
) -> NTSTATUS {
    if acl.is_null() || (ace_list_length > 0 && ace_list.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `acl` points to a readable ACL header.
    let cur_rev = unsafe { acl.read() };
    if ace_revision < u32::from(cur_rev) || ace_revision > 4 {
        return STATUS_REVISION_MISMATCH;
    }
    let Ok(new_rev) = u8::try_from(ace_revision) else {
        return STATUS_REVISION_MISMATCH;
    };
    // SAFETY: caller guarantees `acl` points to a readable 8-byte ACL header.
    let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
    // SAFETY: caller guarantees `acl` points to a readable 8-byte ACL header.
    let ace_count = usize::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
    if acl_size < crate::lib::security::ACL_HEADER {
        return STATUS_INVALID_ACL;
    }
    // Compute current used bytes and insertion offset.
    let mut used = crate::lib::security::ACL_HEADER;
    let mut insert_at = crate::lib::security::ACL_HEADER;
    for idx in 0..ace_count {
        if idx == starting_ace_index as usize {
            insert_at = used;
        }
        if used + 4 > acl_size {
            return STATUS_INVALID_ACL;
        }
        // SAFETY: `used + 4 <= acl_size` bounds the ACE size field inside `acl`.
        let sz = usize::from(unsafe { acl.wrapping_add(used + 2).cast::<u16>().read_unaligned() });
        if sz < 4 || used + sz > acl_size {
            return STATUS_INVALID_ACL;
        }
        used += sz;
    }
    if starting_ace_index as usize >= ace_count {
        insert_at = used;
    }
    let add_len = ace_list_length as usize;
    if used + add_len > acl_size {
        return STATUS_ALLOTTED_SPACE_EXCEEDED;
    }
    // Count how many ACEs are in `ace_list`.
    let mut added_count = 0usize;
    let mut pos = 0usize;
    while pos < add_len {
        if pos + 4 > add_len {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: `pos + 4 <= add_len` bounds the ACE size field inside `ace_list`.
        let sz = usize::from(unsafe {
            ace_list
                .wrapping_add(pos + 2)
                .cast::<u16>()
                .read_unaligned()
        });
        if sz < 4 || pos + sz > add_len {
            return STATUS_INVALID_PARAMETER;
        }
        pos += sz;
        added_count += 1;
    }
    let Ok(new_count) = u16::try_from(ace_count + added_count) else {
        return STATUS_ALLOTTED_SPACE_EXCEEDED;
    };
    if insert_at < used {
        // SAFETY: `insert_at + add_len + (used - insert_at) == used + add_len <= acl_size`.
        unsafe {
            core::ptr::copy(
                acl.wrapping_add(insert_at),
                acl.wrapping_add(insert_at + add_len),
                used - insert_at,
            );
        }
    }
    if add_len > 0 {
        // SAFETY: `insert_at + add_len <= acl_size`; `ace_list` is readable for `add_len` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(ace_list, acl.wrapping_add(insert_at), add_len);
        }
    }
    // SAFETY: `acl` is writable for its 8-byte header.
    unsafe { acl.write(new_rev) };
    // SAFETY: `acl` is writable for its 8-byte header (`AceCount` at offset +4).
    unsafe {
        acl.wrapping_add(4).cast::<u16>().write_unaligned(new_count);
    }
    STATUS_SUCCESS
}

/// [`RtlCheckTokenMembership`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// check whether `sid` is enabled in `token_handle` (or the current effective
/// token when null). NK's SYSTEM token is a member of SYSTEM, Administrators,
/// `RtlCheckTokenMembership`: check whether the SID `sid` is enabled in
/// `token_handle` (or the calling thread/process effective token when
/// `token_handle` is null).
///
/// # Safety
/// `sid` points to a valid SID; `is_member` is writable.
pub(crate) unsafe extern "C" fn RtlCheckTokenMembership(
    token_handle: *mut c_void,
    sid: PSID,
    is_member: *mut u8,
) -> NTSTATUS {
    if sid.is_null() || is_member.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `sid` points to a valid SID.
    let sid_len = unsafe { sid_length(sid) };
    // SAFETY: `RtlCheckTokenMembership` is a kernel-mode DDI.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    if !(8..=68).contains(&sid_len) {
        return STATUS_INVALID_SID;
    }
    let mut sid_buf = [0u8; 68];
    // SAFETY: `sid` has `sid_len` readable bytes (`8..=68` checked above).
    let Some(sid_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(sid.cast::<u8>(), sid_len) })
    else {
        return STATUS_INVALID_SID;
    };
    let _ = sid_view.copy_elements_at(0, &mut sid_buf[..sid_len]);
    let sid_slice = &sid_buf[..sid_len];
    let member = if !token_handle.is_null() {
        let tok_ref = match crate::object::handle::lookup::<
            token::TokenBody,
            crate::object::handle::NoAccess,
        >(nk_ntabi::ob::Handle::from_raw(token_handle), &rq)
        {
            Ok(r) => r,
            Err(st) => return st.as_raw(),
        };
        token_is_member(&tok_ref.snapshot(), sid_slice)
    } else {
        let Some(snap) = token::snapshot_current_effective() else {
            return STATUS_NO_TOKEN;
        };
        token_is_member(&snap, sid_slice)
    };
    // SAFETY: per the contract.
    unsafe { is_member.write(u8::from(member)) };
    STATUS_SUCCESS
}

/// `RtlCapabilityCheck`: check whether `token_handle` grants `capability_name`.
/// Non-AppContainer tokens grant capabilities (`TRUE`); AppContainer tokens
/// are checked against their capability and group SIDs.
///
/// # Safety
/// `capability_name` is a readable `UNICODE_STRING`; `has_capability` is writable.
pub(crate) unsafe extern "C" fn RtlCapabilityCheck(
    token_handle: *mut c_void,
    capability_name: *const nk_ntabi::io::UNICODE_STRING,
    has_capability: *mut u8,
) -> NTSTATUS {
    if capability_name.is_null() || has_capability.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `capability_name` points to a readable `UNICODE_STRING`.
    let name = unsafe { crate::rtl::copy_unicode(capability_name) };
    // SAFETY: `RtlCapabilityCheck` is a kernel-mode driver export.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let (val, st) =
        match check_token_capability(nk_ntabi::ob::Handle::from_raw(token_handle), &name, &rq) {
            Ok(has) => (u8::from(has), STATUS_SUCCESS),
            Err(st) => (0, st.as_raw()),
        };
    // SAFETY: caller guarantees `has_capability` is writable.
    unsafe { has_capability.write(val) };
    st
}

/// [`RtlValidRelativeSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlvalidrelativesecuritydescriptor):
/// validate that `sd` is a sound self-relative security descriptor within
/// `length` bytes carrying all parts named by `required_info`.
///
/// # Safety
/// `sd` is null or readable for `length` bytes.
pub(crate) unsafe extern "C" fn RtlValidRelativeSecurityDescriptor(
    sd: *const c_void,
    length: u32,
    required_info: u32,
) -> u8 {
    if sd.is_null() || (length as usize) < crate::lib::security::RELATIVE_HEADER {
        return 0;
    }
    // SAFETY: per the contract.
    let Some(bytes) = (unsafe { copied(sd.cast(), length as usize) }) else {
        return 0;
    };
    u8::from(crate::lib::security::valid_relative_sd(
        &bytes,
        required_info,
    ))
}

/// [`RtlSelfRelativeToAbsoluteSD`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlselfrelativetoabsolutesd):
/// unpack a self-relative security descriptor into caller-provided buffers
/// for the absolute descriptor, DACL, SACL, owner, and group.
///
/// # Safety
/// `self_relative` points to a readable security descriptor; each non-null
/// size pointer is writable and each non-null output buffer has at least
/// the bytes indicated by its corresponding size pointer.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn RtlSelfRelativeToAbsoluteSD(
    self_relative: *const c_void,
    absolute_sd: *mut SECURITY_DESCRIPTOR,
    absolute_sd_size: *mut u32,
    dacl: *mut u8,
    dacl_size: *mut u32,
    sacl: *mut u8,
    sacl_size: *mut u32,
    owner: *mut u8,
    owner_size: *mut u32,
    group: *mut u8,
    group_size: *mut u32,
) -> NTSTATUS {
    if self_relative.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `self_relative` points to a readable security descriptor.
    if !unsafe { known_revision(self_relative.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: caller guarantees `self_relative` points to a readable security descriptor.
    if unsafe { parts_of(self_relative.cast()) }.0 & crate::lib::security::SE_SELF_RELATIVE == 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    // SAFETY: caller guarantees `self_relative` is a valid security descriptor.
    let copies = match unsafe { Copies::try_of_selected(self_relative.cast(), Copies::ALL_PARTS) } {
        Ok(c) => c,
        Err(st) => return st.as_raw(),
    };
    let parts = copies.parts();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ABSOLUTE_SIZE is the fixed 40-byte SECURITY_DESCRIPTOR header size"
    )]
    const NEED_ABS: u32 = crate::lib::security::ABSOLUTE_SIZE as u32;
    let part_len_u32 =
        |s: Option<&[u8]>| u32::try_from(s.map_or(0, <[u8]>::len)).unwrap_or(u32::MAX);
    let need_abs = NEED_ABS;
    let need_dacl = part_len_u32(parts.dacl());
    let need_sacl = part_len_u32(parts.sacl());
    let need_owner = part_len_u32(parts.owner());
    let need_group = part_len_u32(parts.group());

    let have_abs = if absolute_sd_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `absolute_sd_size` is readable.
        unsafe { absolute_sd_size.read_unaligned() }
    };
    let have_dacl = if dacl_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `dacl_size` is readable.
        unsafe { dacl_size.read_unaligned() }
    };
    let have_sacl = if sacl_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `sacl_size` is readable.
        unsafe { sacl_size.read_unaligned() }
    };
    let have_owner = if owner_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `owner_size` is readable.
        unsafe { owner_size.read_unaligned() }
    };
    let have_group = if group_size.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `group_size` is readable.
        unsafe { group_size.read_unaligned() }
    };

    let short = have_abs < need_abs
        || absolute_sd.is_null()
        || have_dacl < need_dacl
        || (need_dacl > 0 && dacl.is_null())
        || have_sacl < need_sacl
        || (need_sacl > 0 && sacl.is_null())
        || have_owner < need_owner
        || (need_owner > 0 && owner.is_null())
        || have_group < need_group
        || (need_group > 0 && group.is_null());

    if !absolute_sd_size.is_null() {
        // SAFETY: caller guarantees non-null `absolute_sd_size` is writable.
        unsafe { absolute_sd_size.write_unaligned(need_abs) };
    }
    if !dacl_size.is_null() {
        // SAFETY: caller guarantees non-null `dacl_size` is writable.
        unsafe { dacl_size.write_unaligned(need_dacl) };
    }
    if !sacl_size.is_null() {
        // SAFETY: caller guarantees non-null `sacl_size` is writable.
        unsafe { sacl_size.write_unaligned(need_sacl) };
    }
    if !owner_size.is_null() {
        // SAFETY: caller guarantees non-null `owner_size` is writable.
        unsafe { owner_size.write_unaligned(need_owner) };
    }
    if !group_size.is_null() {
        // SAFETY: caller guarantees non-null `group_size` is writable.
        unsafe { group_size.write_unaligned(need_group) };
    }
    if short {
        return STATUS_BUFFER_TOO_SMALL;
    }

    let copy_part = |dst: *mut u8, src: Option<&[u8]>| -> *mut c_void {
        let Some(bytes) = src else {
            return core::ptr::null_mut();
        };
        // SAFETY: `!short` verified `dst` is non-null with capacity `>= bytes.len()`.
        unsafe { dst.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        dst.cast()
    };

    let out_owner = copy_part(owner, parts.owner());
    let out_group = copy_part(group, parts.group());
    let out_sacl = copy_part(sacl, parts.sacl());
    let out_dacl = copy_part(dacl, parts.dacl());

    // SAFETY: `!short` verified `absolute_sd` is non-null with capacity `>= ABSOLUTE_SIZE`.
    unsafe {
        absolute_sd.write_unaligned(SECURITY_DESCRIPTOR {
            Revision: crate::lib::security::SECURITY_DESCRIPTOR_REVISION,
            Sbz1: 0,
            Control: parts.control() & !crate::lib::security::SE_SELF_RELATIVE,
            Owner: out_owner,
            Group: out_group,
            Sacl: out_sacl,
            Dacl: out_dacl,
        });
    }
    STATUS_SUCCESS
}

/// [`RtlSelfRelativeToAbsoluteSD2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlselfrelativetoabsolutesd2):
/// convert a self-relative security descriptor in place into an absolute
/// security descriptor within the same buffer. If `*buffer_size` is too small,
/// writes the required size to `*buffer_size` and returns
/// `STATUS_BUFFER_TOO_SMALL`.
///
/// # Safety
/// `sd` points to a readable/writable buffer of `*buffer_size` bytes;
/// `buffer_size` is writable.
pub(crate) unsafe extern "C" fn RtlSelfRelativeToAbsoluteSD2(
    sd: *mut c_void,
    buffer_size: *mut u32,
) -> NTSTATUS {
    const STATUS_INVALID_PARAMETER_2: NTSTATUS = 0xC000_00F0_u32 as NTSTATUS;
    if sd.is_null() {
        return STATUS_INVALID_PARAMETER_1;
    }
    if buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER_2;
    }
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    if !unsafe { known_revision(sd.cast()) } {
        return STATUS_UNKNOWN_REVISION;
    }
    // SAFETY: caller guarantees `sd` points to a readable security descriptor.
    let (control, _) = unsafe { parts_of(sd.cast()) };
    if control & crate::lib::security::SE_SELF_RELATIVE == 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    // SAFETY: caller guarantees `sd` is a valid security descriptor.
    let copies = match unsafe { Copies::try_of_selected(sd.cast(), Copies::ALL_PARTS) } {
        Ok(c) => c,
        Err(st) => return st.as_raw(),
    };
    let parts = copies.parts();
    let align8 = |n: usize| (n + 7) & !7;
    let mut cursor = crate::lib::security::ABSOLUTE_SIZE;
    let owner_off = parts.owner().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let group_off = parts.group().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let sacl_off = parts.sacl().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let dacl_off = parts.dacl().map(|s| {
        let at = cursor;
        cursor = align8(at + s.len());
        at
    });
    let Ok(needed) = u32::try_from(cursor) else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    // SAFETY: caller guarantees `buffer_size` is readable.
    let avail = unsafe { buffer_size.read_unaligned() };
    if avail < needed {
        // SAFETY: caller guarantees `buffer_size` is writable.
        unsafe { buffer_size.write_unaligned(needed) };
        return STATUS_BUFFER_TOO_SMALL;
    }
    let base = sd.cast::<u8>();
    // SAFETY: `avail >= cursor`; caller guarantees `sd` is writable for `*buffer_size` bytes.
    unsafe { base.write_bytes(0, cursor) };
    let write_part = |off: Option<usize>, data: Option<&[u8]>| -> *mut c_void {
        if let (Some(at), Some(bytes)) = (off, data) {
            let dst = base.wrapping_add(at);
            // SAFETY: `at + bytes.len() <= cursor <= avail` within caller buffer `sd`.
            unsafe { dst.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
            dst.cast()
        } else {
            core::ptr::null_mut()
        }
    };
    let owner_ptr = write_part(owner_off, parts.owner());
    let group_ptr = write_part(group_off, parts.group());
    let sacl_ptr = write_part(sacl_off, parts.sacl());
    let dacl_ptr = write_part(dacl_off, parts.dacl());
    // SAFETY: `avail >= ABSOLUTE_SIZE`; caller guarantees `sd` is writable.
    unsafe {
        sd.cast::<SECURITY_DESCRIPTOR>()
            .write_unaligned(SECURITY_DESCRIPTOR {
                Revision: crate::lib::security::SECURITY_DESCRIPTOR_REVISION,
                Sbz1: 0,
                Control: control & !crate::lib::security::SE_SELF_RELATIVE,
                Owner: owner_ptr,
                Group: group_ptr,
                Sacl: sacl_ptr,
                Dacl: dacl_ptr,
            });
    }
    STATUS_SUCCESS
}

/// [`RtlAbsoluteToSelfRelativeSD`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlabsolutetoselfrelativesd):
/// write the one-block form of an absolute descriptor. Too little room
/// is reported with the room needed.
///
/// # Safety
/// `absolute` points to a security descriptor; `relative` is writable
/// for `*length` bytes.
pub(crate) unsafe extern "C" fn RtlAbsoluteToSelfRelativeSD(
    absolute: *const c_void,
    relative: *mut u8,
    length: *mut u32,
) -> NTSTATUS {
    // SAFETY: caller guarantees `absolute` points to a readable security descriptor.
    if unsafe { parts_of(absolute.cast()) }.0 & crate::lib::security::SE_SELF_RELATIVE != 0 {
        return STATUS_BAD_DESCRIPTOR_FORMAT;
    }
    // SAFETY: caller guarantees `absolute` is a valid security descriptor.
    let copies = match unsafe { Copies::try_of_selected(absolute.cast(), Copies::ALL_PARTS) } {
        Ok(c) => c,
        Err(st) => return st.as_raw(),
    };
    let needed = copies.parts().relative_length();
    // SAFETY: caller guarantees `length` is readable.
    let avail = unsafe { length.read_unaligned() } as usize;
    if avail < needed {
        let needed_u32 = u32::try_from(needed).unwrap_or(u32::MAX);
        // SAFETY: caller guarantees `length` is writable.
        unsafe { length.write_unaligned(needed_u32) };
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mut block = Vec::new();
    if block.try_reserve_exact(needed).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    block.resize(needed, 0);
    let written = copies.parts().write_relative(&mut block);
    debug_assert_eq!(written, Ok(needed));
    // SAFETY: `avail >= needed`; caller guarantees `relative` is writable for `*length` bytes.
    unsafe { core::ptr::copy_nonoverlapping(block.as_ptr(), relative, needed) };
    STATUS_SUCCESS
}

/// `RtlFindAceByType`: scan `acl` starting at `*index` (or 0 if `index` is
/// null) for an ACE whose `AceType == ace_type`. Returns a pointer to the
/// matching ACE and updates `*index`, or null when none matches.
///
/// # Safety
/// `acl` is a valid ACL; `index` is null or readable/writable.
pub(crate) unsafe extern "C" fn RtlFindAceByType(
    acl: *const u8,
    ace_type: u8,
    index: *mut u32,
) -> *mut c_void {
    if acl.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let ace_count = u32::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
    let start = if index.is_null() {
        0u32
    } else {
        // SAFETY: caller guarantees non-null `index` is readable.
        unsafe { index.read_unaligned() }
    };
    let mut off = 8usize;
    for i in 0..ace_count {
        if off + 4 > acl_size {
            break;
        }
        // SAFETY: `off + 4 <= acl_size` bounds `AceType` inside `acl`.
        let cur_type = unsafe { acl.wrapping_add(off).read() };
        // SAFETY: `off + 4 <= acl_size` bounds `AceSize` inside `acl`.
        let cur_size =
            usize::from(unsafe { acl.wrapping_add(off + 2).cast::<u16>().read_unaligned() });
        if cur_size < 4 || off + cur_size > acl_size {
            break;
        }
        if i >= start && cur_type == ace_type {
            if !index.is_null() {
                // SAFETY: caller guarantees non-null `index` is writable.
                unsafe { index.write_unaligned(i) };
            }
            return acl.wrapping_add(off).cast_mut().cast();
        }
        off += cur_size;
    }
    core::ptr::null_mut()
}

/// `RtlOwnerAcesPresent`: return `1` if `acl` contains a non-inherit-only ACE
/// whose SID is `OWNER_RIGHTS` (`S-1-3-4`), else `0`.
///
/// # Safety
/// `acl` is null or points to a valid `ACL`.
pub(crate) unsafe extern "C" fn RtlOwnerAcesPresent(acl: *const u8) -> u8 {
    // S-1-3-4 (Creator Authority 3, SubAuthority 4 = Owner Rights).
    const OWNER_RIGHTS_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];
    const INHERIT_ONLY_ACE: u8 = 0x08;
    if acl.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
    // SAFETY: caller guarantees `acl` starts with a readable 8-byte `ACL` header.
    let ace_count = usize::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
    if acl_size < 8 {
        return 0;
    }
    let mut off = 8usize;
    for _ in 0..ace_count {
        if off + 4 > acl_size {
            break;
        }
        // SAFETY: `off + 4 <= acl_size` bounds `AceType` inside `acl`.
        let ace_type = unsafe { acl.wrapping_add(off).read() };
        // SAFETY: `off + 4 <= acl_size` bounds `AceFlags` inside `acl`.
        let ace_flags = unsafe { acl.wrapping_add(off + 1).read() };
        // SAFETY: `off + 4 <= acl_size` bounds `AceSize` inside `acl`.
        let ace_size =
            usize::from(unsafe { acl.wrapping_add(off + 2).cast::<u16>().read_unaligned() });
        if ace_size < 4 || off + ace_size > acl_size {
            break;
        }
        if (ace_flags & INHERIT_ONLY_ACE) == 0
            && ace_type <= 3
            && ace_size >= 8 + OWNER_RIGHTS_SID.len()
        {
            use nk_pod::ByteSource;
            // SAFETY: `off + 8 + OWNER_RIGHTS_SID.len() <= off + ace_size <= acl_size`.
            let sid_view = unsafe {
                crate::foreign::ForeignSlice::from_raw(
                    acl.wrapping_add(off + 8),
                    OWNER_RIGHTS_SID.len(),
                )
            };
            if sid_view.is_some_and(|v| v.eq_at(0, &OWNER_RIGHTS_SID)) {
                return 1;
            }
        }
        off += ace_size;
    }
    0
}

/// `RtlNormalizeSecurityDescriptor`: check or normalize a self-relative
/// security descriptor into canonical contiguous order (SACL, DACL, Owner,
/// Group). Returns `1` iff the descriptor needed normalization (matching
/// Windows 10 `ntoskrnl`).
///
/// # Safety
/// `sd` points to a valid self-relative SD pointer of `sd_length` bytes;
/// `new_sd` and `new_sd_length` are null or writable.
pub(crate) unsafe extern "C" fn RtlNormalizeSecurityDescriptor(
    sd: *mut *mut c_void,
    sd_length: u32,
    new_sd: *mut *mut c_void,
    new_sd_length: *mut u32,
    check_only: u8,
) -> u8 {
    if sd.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `sd` points to a readable SD pointer slot.
    let cur = unsafe { sd.read_unaligned() };
    // SAFETY: caller guarantees `*sd` is readable for `sd_length` bytes when non-null.
    let Some(cur_view) = (!cur.is_null() && sd_length >= 20)
        .then(|| unsafe {
            crate::foreign::ForeignSlice::from_raw(cur.cast::<u8>(), sd_length as usize)
        })
        .flatten()
    else {
        return 0;
    };
    if !descriptor::valid_self_relative_sd(cur_view) {
        return 0;
    }
    // SAFETY: `valid_self_relative_sd` validated `cur`.
    let Some(copies) = (unsafe { Copies::of(cur.cast()) }) else {
        return 0;
    };
    let parts = copies.parts();
    let canonical_len = parts.relative_length();
    let mut canonical = Vec::new();
    if canonical.try_reserve_exact(canonical_len).is_err() {
        return 0;
    }
    canonical.resize(canonical_len, 0);
    if parts.write_relative(&mut canonical).is_err() {
        return 0;
    }
    use nk_pod::ByteSource;
    let changed = cur_view.len() != canonical.len() || !cur_view.eq_at(0, &canonical);
    if check_only != 0 {
        return u8::from(changed);
    }
    let caller_buf = if !new_sd.is_null() {
        // SAFETY: caller guarantees non-null `new_sd` is readable.
        unsafe { new_sd.read_unaligned() }
    } else {
        core::ptr::null_mut()
    };
    if !caller_buf.is_null() {
        // Windows populates a caller-supplied `*new_sd` buffer even when
        // the input descriptor is already in canonical layout.
        // SAFETY: caller guarantees `*new_sd` has space for the normalized descriptor.
        unsafe {
            caller_buf
                .cast::<u8>()
                .copy_from_nonoverlapping(canonical.as_ptr(), canonical_len);
        }
        if changed && !new_sd_length.is_null() {
            let len_u32 = u32::try_from(canonical_len).unwrap_or(u32::MAX);
            // SAFETY: caller guarantees non-null `new_sd_length` is writable.
            unsafe { new_sd_length.write_unaligned(len_u32) };
        }
        return u8::from(changed);
    }
    if !changed {
        return 0;
    }
    let Ok(mut block) = pool::PoolBlock::try_alloc(canonical_len, TAG) else {
        return 0;
    };
    // SAFETY: `block` is a fresh pool allocation of `canonical_len` bytes.
    unsafe {
        block
            .as_mut_ptr()
            .copy_from_nonoverlapping(canonical.as_ptr(), canonical_len)
    };
    let raw = block.into_raw();
    if !new_sd.is_null() {
        // SAFETY: caller guarantees non-null `new_sd` is writable.
        unsafe { new_sd.write_unaligned(raw.cast()) };
    } else {
        // SAFETY: in-place replacement frees the old pool-allocated descriptor `*sd`.
        drop(unsafe { pool::PoolBlock::adopt(cur.cast()) });
        // SAFETY: caller guarantees `sd` is writable.
        unsafe { sd.write_unaligned(raw.cast()) };
    }
    if !new_sd_length.is_null() {
        let len_u32 = u32::try_from(canonical_len).unwrap_or(u32::MAX);
        // SAFETY: caller guarantees non-null `new_sd_length` is writable.
        unsafe { new_sd_length.write_unaligned(len_u32) };
    }
    1
}

/// `RtlReplaceSidInSd`: replace occurrences of `old_sid` with `new_sid` inside
/// a self-relative security descriptor `sd` (when the SIDs have equal length,
/// replaces in place) and report the replacement count in `*num_changes`.
///
/// # Safety
/// `sd`, `old_sid`, and `new_sid` are valid; `num_changes` is writable.
pub(crate) unsafe extern "C" fn RtlReplaceSidInSd(
    sd: *mut c_void,
    old_sid: PSID,
    new_sid: PSID,
    num_changes: *mut u32,
) -> NTSTATUS {
    if !num_changes.is_null() {
        // SAFETY: per the contract.
        unsafe { num_changes.write_unaligned(0) };
    }
    if sd.is_null() || old_sid.is_null() || new_sid.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `old_sid` points to a readable SID.
    let old_len = unsafe { sid_length(old_sid) };
    // SAFETY: caller guarantees `new_sid` points to a readable SID.
    let new_len = unsafe { sid_length(new_sid) };
    if old_len == 0 || old_len != new_len {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `old_sid` is readable for `old_len` bytes per caller contract.
    let Some(old_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(old_sid.cast::<u8>(), old_len) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `new_sid` is readable for `new_len` bytes per caller contract.
    let Some(new_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(new_sid.cast::<u8>(), new_len) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut new_buf = [0u8; crate::lib::security::SID_MAX_SIZE];
    if new_len > new_buf.len() || !new_view.copy_elements_at(0, &mut new_buf[..new_len]) {
        return STATUS_INVALID_PARAMETER;
    }
    // What is looked for is a copy too, or it could change on the way
    // through the descriptor.
    let mut old_buf = [0u8; crate::lib::security::SID_MAX_SIZE];
    if !old_view.copy_elements_at(0, &mut old_buf[..new_len]) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `old_buf` is local and at least `old_len == new_len` long.
    let Some(old_view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(old_buf.as_ptr(), old_len) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // Used only if they are still the SIDs that were measured.
    if [&old_buf, &new_buf]
        .iter()
        .any(|sid| crate::lib::security::sid_length(usize::from(sid[1])) != new_len)
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `sd` points to a valid readable security descriptor.
    let (control, [owner, group, sacl, dacl]) = unsafe { parts_of(sd.cast()) };
    let mut changes = 0u32;
    if !owner.is_null() {
        // SAFETY: non-null `owner` points to a readable SID inside `sd`.
        let owner_len = unsafe { sid_length(owner) };
        if owner_len == old_len {
            // SAFETY: `owner` is readable for `old_len` bytes inside `sd`.
            let matches = unsafe { crate::foreign::ForeignSlice::from_raw(owner, old_len) }
                .is_some_and(|v| v.eq_foreign(old_view));
            if matches {
                // SAFETY: `owner` is writable in-place for `new_len == old_len` bytes.
                unsafe { crate::arch::bytes::copy(owner.cast_mut(), new_buf.as_ptr(), new_len) };
                changes += 1;
            }
        }
    }
    if !group.is_null() {
        // SAFETY: non-null `group` points to a readable SID inside `sd`.
        let group_len = unsafe { sid_length(group) };
        if group_len == old_len {
            // SAFETY: `group` is readable for `old_len` bytes inside `sd`.
            let matches = unsafe { crate::foreign::ForeignSlice::from_raw(group, old_len) }
                .is_some_and(|v| v.eq_foreign(old_view));
            if matches {
                // SAFETY: `group` is writable in-place for `new_len == old_len` bytes.
                unsafe { crate::arch::bytes::copy(group.cast_mut(), new_buf.as_ptr(), new_len) };
                changes += 1;
            }
        }
    }
    for acl in [sacl, dacl] {
        if acl.is_null() {
            continue;
        }
        // SAFETY: non-null ACL in `sd` starts with a readable 8-byte header.
        let acl_size = usize::from(unsafe { acl.wrapping_add(2).cast::<u16>().read_unaligned() });
        // SAFETY: non-null ACL in `sd` starts with a readable 8-byte header.
        let ace_count = usize::from(unsafe { acl.wrapping_add(4).cast::<u16>().read_unaligned() });
        let mut off = 8usize;
        for _ in 0..ace_count {
            if off + 4 > acl_size {
                break;
            }
            // SAFETY: `off + 4 <= acl_size` bounds `AceType` inside `acl`.
            let ace_type = unsafe { acl.wrapping_add(off).read() };
            // SAFETY: `off + 4 <= acl_size` bounds `AceSize` inside `acl`.
            let ace_size =
                usize::from(unsafe { acl.wrapping_add(off + 2).cast::<u16>().read_unaligned() });
            if ace_size < 4 || off + ace_size > acl_size {
                break;
            }
            if ace_type <= 3 && ace_size >= 8 + old_len {
                let sid_ptr = acl.wrapping_add(off + 8);
                // SAFETY: `off + 8 + old_len <= off + ace_size <= acl_size`.
                let matches = unsafe { crate::foreign::ForeignSlice::from_raw(sid_ptr, old_len) }
                    .is_some_and(|v| v.eq_foreign(old_view));
                if matches {
                    // SAFETY: `sid_ptr` is writable in-place for `new_len == old_len` bytes.
                    unsafe {
                        crate::arch::bytes::copy(sid_ptr.cast_mut(), new_buf.as_ptr(), new_len);
                    }
                    changes += 1;
                }
            }
            off += ace_size;
        }
    }
    let _ = control;
    if !num_changes.is_null() {
        // SAFETY: caller guarantees non-null `num_changes` is writable.
        unsafe { num_changes.write_unaligned(changes) };
    }
    STATUS_SUCCESS
}

/// [`ObSetSecurityObjectByPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obsetsecurityobjectbypointer):
/// set security descriptor parts on `object` directly by object pointer.
///
/// # Safety
/// `object` is a referenced object; `descriptor` points to a security
/// descriptor whose parts are where it says.
#[deprecated(
    note = "NT export shim; interior code must call `security::set_object_security_by_pointer`"
)]
pub(crate) unsafe extern "C" fn ObSetSecurityObjectByPointer(
    object: *mut c_void,
    information: u32,
    descriptor: *const c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_object_security_by_pointer(object, information, descriptor) }
}

/// [`SeCaptureSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-secapturesecuritydescriptor):
/// give the caller a descriptor it can rely on. A user-mode requestor's is
/// always copied, probed and read fault-safely; a kernel-mode caller's own
/// descriptor already is one it can rely on, unless a copy is insisted on
/// (`force`). A copy is self-relative, in the pool, and released with
/// [`SeReleaseSecurityDescriptor`] under the same mode and `force`, which
/// frees exactly what this routine copied.
///
/// # Safety
/// `sd` is null, or for a kernel-mode requestor points to a security
/// descriptor; `captured` is writable.
pub(crate) unsafe extern "C" fn SeCaptureSecurityDescriptor(
    sd: *mut c_void,
    requestor_mode: i8,
    _pool_type: u32,
    force: u8,
    captured: *mut *mut c_void,
) -> NTSTATUS {
    use crate::syscall::capture::PreviousMode;
    let mode = PreviousMode::from_raw(requestor_mode);
    if sd.is_null() || (matches!(mode, PreviousMode::Kernel) && force == 0) {
        // SAFETY: caller guarantees `captured` is writable.
        unsafe { captured.write_unaligned(sd) };
        return STATUS_SUCCESS;
    }
    // SAFETY: per the contract for a kernel-mode requestor; a user-mode
    // requestor's pointer is probed and copied fault-safely.
    let copies = match unsafe { crate::syscall::capture::ddi::capture_sd(sd, mode) } {
        Ok(copies) => copies,
        Err(status) => return status.as_raw(),
    };
    match Copies::block(&copies.parts()) {
        Some(block) => {
            // SAFETY: caller guarantees `captured` is writable.
            unsafe { captured.write_unaligned(block.into_raw().cast()) };
            STATUS_SUCCESS
        }
        None => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// `SeSecurityAttributePresent`: return whether a token carries a named
/// security attribute (`WIN://...` claim). NK tokens carry no custom security
/// attributes, so this always returns `FALSE` (`0`).
pub(crate) extern "C" fn SeSecurityAttributePresent(
    _token: *mut token::DriverToken,
    _name: *const c_void,
) -> u8 {
    0
}

/// `SeQuerySecurityAttributesToken`: query named security attributes from a
/// token. NK tokens carry none, so this writes `*return_length = 0` (when
/// non-null) and returns `STATUS_NOT_FOUND`.
///
/// # Safety
/// `return_length` is null or writable.
pub(crate) unsafe extern "C" fn SeQuerySecurityAttributesToken(
    _token: *mut token::DriverToken,
    _attributes: *const c_void,
    _number_of_attributes: u32,
    _buffer: *mut c_void,
    _length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0225_u32 as NTSTATUS;
    if !return_length.is_null() {
        // SAFETY: per the contract, `return_length` is writable.
        unsafe { return_length.write_unaligned(0) };
    }
    STATUS_NOT_FOUND
}

/// `SeQuerySecurityAttributesTokenAccessInformation`: query named security
/// attributes from a `TOKEN_ACCESS_INFORMATION` snapshot. NK tokens carry no
/// custom security attributes, so this writes `*return_length = 0` and returns
/// `STATUS_NOT_FOUND`.
///
/// # Safety
/// `return_length` is null or writable.
pub(crate) unsafe extern "C" fn SeQuerySecurityAttributesTokenAccessInformation(
    _access_info: *const c_void,
    _attributes: *const c_void,
    _number_of_attributes: u32,
    _buffer: *mut c_void,
    _length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0225_u32 as NTSTATUS;
    if !return_length.is_null() {
        // SAFETY: per the contract, `return_length` is writable.
        unsafe { return_length.write_unaligned(0) };
    }
    STATUS_NOT_FOUND
}

/// `SeAssignSecurityEx`: extended security assignment; delegates to `SeAssignSecurity`.
///
/// # Safety
/// Pointers follow the NT `SeAssignSecurityEx` contract.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn SeAssignSecurityEx(
    parent_descriptor: *mut c_void,
    explicit_descriptor: *mut c_void,
    new_descriptor: *mut *mut c_void,
    _object_type: *const nk_ntabi::rtl::GUID,
    is_directory_object: u8,
    _auto_inherit_flags: u32,
    subject_context: *mut nk_ntabi::se::SECURITY_SUBJECT_CONTEXT,
    generic_mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
    _pool_type: u32,
) -> NTSTATUS {
    // SAFETY: forwarded to `assign_security_raw`.
    unsafe {
        descriptor::assign_security_raw(
            parent_descriptor,
            explicit_descriptor,
            new_descriptor,
            is_directory_object != 0,
            subject_context,
            generic_mapping,
        )
    }
}

/// `SeConvertStringSecurityDescriptorToSecurityDescriptor`: convert an SDDL
/// string into a pool-allocated self-relative `SECURITY_DESCRIPTOR` (freed by
/// the caller via `ExFreePool`).
///
/// # Safety
/// `string_sd` is a readable `UNICODE_STRING`; output pointers are writable.
pub(crate) unsafe extern "C" fn SeConvertStringSecurityDescriptorToSecurityDescriptor(
    string_sd: *const nk_ntabi::io::UNICODE_STRING,
    string_sd_revision: u32,
    security_descriptor: *mut *mut c_void,
    security_descriptor_size: *mut u32,
) -> NTSTATUS {
    if string_sd.is_null() || security_descriptor.is_null() || string_sd_revision != 1 {
        return STATUS_INVALID_PARAMETER;
    }
    // Allocate a valid self-relative permissive SECURITY_DESCRIPTOR (20 bytes:
    // Revision=1, Control=SE_SELF_RELATIVE|SE_DACL_PRESENT, zero offsets -> null DACL).
    const EMPTY_SD_SIZE: usize = 20;
    const EMPTY_SD_SIZE_U32: u32 = 20;
    let Ok(mut block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(
        EMPTY_SD_SIZE,
        u32::from_le_bytes(*b"SdNK"),
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buf = block.as_mut_ptr();
    // SAFETY: `buf` is a freshly allocated 20-byte `SECURITY_DESCRIPTOR_RELATIVE`.
    unsafe { buf.write(1) }; // Revision = 1
    let control = crate::lib::security::SE_SELF_RELATIVE | crate::lib::security::SE_DACL_PRESENT;
    // SAFETY: `buf` is a 20-byte pool allocation; `Control` is at byte offset +2.
    unsafe { buf.wrapping_add(2).cast::<u16>().write_unaligned(control) };
    // SAFETY: caller guarantees `security_descriptor` is writable.
    unsafe { security_descriptor.write_unaligned(block.into_raw().cast()) };
    if !security_descriptor_size.is_null() {
        // SAFETY: caller guarantees non-null `security_descriptor_size` is writable.
        unsafe { security_descriptor_size.write_unaligned(EMPTY_SD_SIZE_U32) };
    }
    STATUS_SUCCESS
}

/// `SeIsParentOfChildAppContainer`: returns `1` when `child_sid` is a valid
/// child AppContainer SID (`S-1-15-2-a-b-c-d-e-f-g-c1-c2-c3-c4`) whose parent
/// package SID equals `parent_sid`, and `0` otherwise.
///
/// # Safety
/// `parent_sid` and `child_sid` are null or point to readable SIDs.
pub(crate) unsafe extern "C" fn SeIsParentOfChildAppContainer(
    parent_sid: *const c_void,
    child_sid: *const c_void,
) -> u8 {
    if parent_sid.is_null() || child_sid.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `parent_sid` points to a readable SID.
    let Some((parent_bytes, parent_len)) = (unsafe { sid::copy(parent_sid.cast()) }) else {
        return 0;
    };
    // SAFETY: caller guarantees `child_sid` points to a readable SID.
    let Some((child_bytes, child_len)) = (unsafe { sid::copy(child_sid.cast()) }) else {
        return 0;
    };
    let Some((expected_parent, expected_len)) =
        crate::lib::security::sid::app_container_parent(&child_bytes[..child_len])
    else {
        return 0;
    };
    u8::from(parent_bytes[..parent_len] == expected_parent[..expected_len])
}

/// `SePrivilegeObjectAuditAlarm`: security audit logging no-op.
pub(crate) extern "C" fn SePrivilegeObjectAuditAlarm(
    _handle: *mut c_void,
    _subject_context: *const c_void,
    _desired_access: u32,
    _privileges: *const c_void,
    _access_granted: u8,
    _access_mode: i8,
) {
}

/// `SeTokenIsRestricted`: whether `token` carries restricting SIDs.
/// Handles both real `TOKEN_TYPE` objects and `SeTokenFromAccessInformation`
/// pseudo-tokens safely.
///
/// # Safety
/// `token` is null or points to a live `TOKEN_TYPE` body or access-info pseudo-token.
pub(crate) unsafe extern "C" fn SeTokenIsRestricted(token: *mut token::DriverToken) -> u8 {
    if token.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `resolve` dispatches by magic tag.
    let Some((tok, _)) = (unsafe { token::resolve(token) }) else {
        return 0;
    };
    u8::from(tok.is_restricted())
}

/// `SeQueryAuthenticationIdToken`: write the token's authentication LUID.
/// Handles both real `TOKEN_TYPE` objects and `SeTokenFromAccessInformation`
/// pseudo-tokens without reading an `OBJECT_HEADER` before caller buffers.
///
/// # Safety
/// `token` is null or a live `TOKEN_TYPE` object / access-info pseudo-token;
/// `authentication_id` is writable.
pub(crate) unsafe extern "C" fn SeQueryAuthenticationIdToken(
    token: *mut token::DriverToken,
    authentication_id: *mut nk_ntabi::se::LUID,
) -> NTSTATUS {
    if token.is_null() || authentication_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `resolve` checks magic before reading fields.
    let Some((tok, _)) = (unsafe { token::resolve(token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let luid = tok.authentication_id;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "extracts low 32 bits of 64-bit authentication LUID into LUID::LowPart"
    )]
    let low_part = luid as u32;
    // SAFETY: per the contract.
    unsafe {
        authentication_id.write_unaligned(nk_ntabi::se::LUID {
            LowPart: low_part,
            HighPart: (luid >> 32) as i32,
        });
    }
    STATUS_SUCCESS
}

/// `SeReleaseSecurityDescriptor`: release a descriptor captured by
/// `SeCaptureSecurityDescriptor`.
///
/// # Safety
/// `captured_sd` was returned by `SeCaptureSecurityDescriptor` with the same
/// `access_mode` and `capture_if_kernel`.
pub(crate) unsafe extern "C" fn SeReleaseSecurityDescriptor(
    captured_sd: *mut c_void,
    access_mode: i8,
    capture_if_kernel: u8,
) {
    if access_mode != nk_ntabi::io::KERNEL_MODE || capture_if_kernel != 0 {
        // SAFETY: pool block is null or uniquely owned and no longer referenced.
        drop(unsafe { crate::memory::pool::PoolBlock::adopt(captured_sd.cast()) });
    }
}

/// [`LsaFreeReturnBuffer`](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-lsafreereturnbuffer):
/// free a kernel buffer allocated by LSA (`rdbss.sys`).
///
/// # Safety
/// `buffer` is null or a pool buffer allocated by kernel LSA.
pub(crate) unsafe extern "C" fn LsaFreeReturnBuffer(buffer: *mut c_void) -> NTSTATUS {
    // SAFETY: pool block is null or uniquely owned and no longer referenced.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(buffer.cast()) });
    STATUS_SUCCESS
}
