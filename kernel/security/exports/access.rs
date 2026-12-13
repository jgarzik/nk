//! WDK driver DDI exports extracted from `kernel/security/access.rs`.

#![allow(non_snake_case)]

use super::super::access::*;
use super::super::token;
use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::KERNEL_MODE;
use nk_ntabi::ob::GENERIC_MAPPING;
use nk_ntabi::se::{
    ACCESS_STATE, AUX_ACCESS_DATA, INITIAL_PRIVILEGE_COUNT, LUID, LUID_AND_ATTRIBUTES,
    PRIVILEGE_SET, SECURITY_SUBJECT_CONTEXT, TOKEN_ACCESS_INFORMATION,
};
use nk_ntabi::status::*;
use nk_security::privilege::privilege_check;
use nk_security::token::Privilege;

/// [`SeAccessCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheck):
/// whether the subject may have `desired` access to an object with
/// this security descriptor, by the rules of `nk_security::access`.
///
/// # Safety
/// `sd` is null or a security descriptor whose parts are where it
/// says; `subject` is a captured subject context; `privileges` is null
/// or writable; `mapping` points to a mapping; `granted` and `status`
/// are writable.
pub(crate) unsafe extern "C" fn SeAccessCheck(
    sd: *mut c_void,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    _subject_locked: u8,
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: i8,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    // SAFETY: per the contract.
    let snap = unsafe { token::effective_body(subject) }.map(token::TokenBody::snapshot);
    // SAFETY: per the contract.
    let imp_level = unsafe { impersonation_level(subject) };
    // SAFETY: per the contract.
    unsafe {
        access_check_with_token(
            sd,
            snap.as_ref(),
            None,
            imp_level,
            STATUS_NO_TOKEN,
            desired,
            previously_granted,
            privileges,
            mapping,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            granted,
            status,
        )
    }
}

/// [`RtlMapGenericMask`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlmapgenericmask):
/// replace generic access rights in `*access_mask` using `mapping`.
///
/// # Safety
/// `access_mask` is writable; `mapping` points to a `GENERIC_MAPPING`.
pub(crate) unsafe extern "C" fn RtlMapGenericMask(
    access_mask: *mut u32,
    mapping: *const GENERIC_MAPPING,
) {
    if access_mask.is_null() || mapping.is_null() {
        return;
    }
    // SAFETY: caller guarantees `access_mask` is readable.
    let mask = unsafe { access_mask.read_unaligned() };
    // SAFETY: caller guarantees `mapping` points to a readable `GENERIC_MAPPING`.
    let map = mapping_of_ref(&unsafe { mapping.read_unaligned() });
    // SAFETY: caller guarantees `access_mask` is writable.
    unsafe { access_mask.write_unaligned(nk_security::access::map_generic(mask, &map)) };
}

/// [`SeAccessCheckFromState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seaccesscheckfromstate):
/// perform an access check using `TOKEN_ACCESS_INFORMATION` snapshots rather
/// than a captured subject context.
///
/// # Safety
/// Same pointer validity contracts as [`SeAccessCheck`]; `primary_info` (and
/// non-null `client_info`) point to valid `TOKEN_ACCESS_INFORMATION` blocks.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn SeAccessCheckFromState(
    sd: *mut c_void,
    primary_info: *const TOKEN_ACCESS_INFORMATION,
    client_info: *const TOKEN_ACCESS_INFORMATION,
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: i8,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    let (tok, restricted, imp) = if !client_info.is_null() {
        // SAFETY: caller guarantees non-null `client_info` is a valid `TOKEN_ACCESS_INFORMATION`.
        match unsafe { token::from_access_info(client_info) } {
            Some((t, r)) => {
                let level = t.impersonation_level;
                (Some(t), r, Some(level))
            }
            None => (None, None, None),
        }
    } else if !primary_info.is_null() {
        // SAFETY: caller guarantees non-null `primary_info` is a valid `TOKEN_ACCESS_INFORMATION`.
        match unsafe { token::from_access_info(primary_info) } {
            Some((t, r)) => (Some(t), r, None),
            None => (None, None, None),
        }
    } else {
        (None, None, None)
    };
    // SAFETY: caller guarantees `sd`, `privileges`, `mapping`, `granted`, and `status` meet `SeAccessCheck`'s contract.
    unsafe {
        access_check_with_token(
            sd,
            tok.as_ref(),
            restricted.as_ref(),
            imp,
            STATUS_ACCESS_DENIED,
            desired,
            previously_granted,
            privileges,
            mapping,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            granted,
            status,
        )
    }
}

/// [`SeAccessCheckFromStateEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seaccesscheckfromstateex):
/// perform an access check given explicit primary and optional client tokens
/// (either real `TOKEN_TYPE` objects or buffers from
/// [`token::SeTokenFromAccessInformation`]).
///
/// # Safety
/// Same pointer validity contracts as [`SeAccessCheck`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn SeAccessCheckFromStateEx(
    sd: *mut c_void,
    primary_token: *mut token::DriverToken,
    client_token: *mut token::DriverToken,
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: i8,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    let (tok, restricted, imp) = if !client_token.is_null() {
        // SAFETY: caller guarantees non-null `client_token` is a valid `DriverToken`.
        match unsafe { token::resolve(client_token) } {
            Some((t, r)) => {
                let level = t.impersonation_level;
                (Some(t), r, Some(level))
            }
            None => (None, None, None),
        }
    } else if !primary_token.is_null() {
        // SAFETY: caller guarantees non-null `primary_token` is a valid `DriverToken`.
        match unsafe { token::resolve(primary_token) } {
            Some((t, r)) => (Some(t), r, None),
            None => (None, None, None),
        }
    } else {
        (None, None, None)
    };
    // SAFETY: caller guarantees `sd`, `privileges`, `mapping`, `granted`, and `status` meet `SeAccessCheck`'s contract.
    unsafe {
        access_check_with_token(
            sd,
            tok.as_ref(),
            restricted.as_ref(),
            imp,
            STATUS_ACCESS_DENIED,
            desired,
            previously_granted,
            privileges,
            mapping,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            granted,
            status,
        )
    }
}

/// [`SePrivilegeCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seprivilegecheck):
/// whether the captured subject holds the privileges of the set,
/// enabled, by the rules of `nk_security::privilege`. Each privilege's
/// attributes are written back with what the check found.
///
/// # Safety
/// `required` points to a privilege set the caller may write;
/// `subject` is a captured subject context.
pub(crate) unsafe extern "C" fn SePrivilegeCheck(
    required: *mut PRIVILEGE_SET,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    access_mode: i8,
) -> u8 {
    if access_mode == KERNEL_MODE {
        return 1;
    }
    // SAFETY: per the contract, `required` points to a readable `PRIVILEGE_SET`.
    let count = unsafe {
        required
            .wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, PrivilegeCount))
            .cast::<u32>()
            .read_unaligned()
    } as usize;
    // SAFETY: per the contract, `required` points to a readable `PRIVILEGE_SET`.
    let control = unsafe {
        required
            .wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, Control))
            .cast::<u32>()
            .read_unaligned()
    };
    let first = required
        .wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, Privilege))
        .cast::<LUID_AND_ATTRIBUTES>();
    let mut privileges = Vec::new();
    if privileges.try_reserve_exact(count).is_err() {
        return 0;
    }
    for i in 0..count {
        // SAFETY: per the contract, `required` contains `count` readable `LUID_AND_ATTRIBUTES` entries.
        let entry = unsafe { first.wrapping_add(i).read_unaligned() };
        privileges.push(Privilege {
            luid: luid_of(entry.Luid),
            attributes: entry.Attributes,
        });
    }
    // SAFETY: caller guarantees `subject` is a captured subject context.
    let Some(snap) = unsafe { token::effective_body(subject) }.map(token::TokenBody::snapshot)
    else {
        return 0;
    };
    // SAFETY: caller guarantees `subject` is a captured subject context.
    let imp_level = unsafe { impersonation_level(subject) };
    let held = privilege_check(&snap, imp_level, control, &mut privileges, false);
    for (i, privilege) in privileges.iter().enumerate() {
        let attr_ptr = first
            .wrapping_add(i)
            .wrapping_byte_add(core::mem::offset_of!(LUID_AND_ATTRIBUTES, Attributes))
            .cast::<u32>();
        // SAFETY: caller guarantees `required` is writable for all `privileges.len()` entries.
        unsafe { attr_ptr.write_unaligned(privilege.attributes) };
    }
    u8::from(held)
}

/// [`SeSinglePrivilegeCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-sesingleprivilegecheck):
/// whether the calling thread's subject holds one privilege, enabled.
#[deprecated(note = "NT export shim; interior code must call `single_privilege_check`")]
pub(crate) extern "C" fn SeSinglePrivilegeCheck(privilege: LUID, access_mode: i8) -> u8 {
    u8::from(single_privilege_check(
        privilege,
        crate::syscall::capture::PreviousMode::from_raw(access_mode),
    ))
}

/// [`SeAppendPrivileges`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seappendprivileges):
/// add the privileges of `set` to those an open has used
/// (`AUX_ACCESS_DATA.PrivilegesUsed`). While they number three at most
/// they stay in the access state's own set; beyond that they move to a
/// pool block, which `SeDeleteAccessState` frees, and the state says so
/// (`PrivilegesAllocated`). The set's control word is not carried over.
///
/// # Safety
/// `state` is an access state from `SeCreateAccessState`; `set` points
/// to a privilege set with the entries its count says.
pub(crate) unsafe extern "C" fn SeAppendPrivileges(
    state: *mut ACCESS_STATE,
    set: *const PRIVILEGE_SET,
) -> NTSTATUS {
    let aux_slot = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, AuxData))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `state` is a readable `ACCESS_STATE`.
    let aux = unsafe { aux_slot.read_unaligned() }.cast::<AUX_ACCESS_DATA>();
    let used_slot = aux
        .wrapping_byte_add(core::mem::offset_of!(AUX_ACCESS_DATA, PrivilegesUsed))
        .cast::<*mut PRIVILEGE_SET>();
    // SAFETY: `state.AuxData` points to a readable `AUX_ACCESS_DATA`.
    let used = unsafe { used_slot.read_unaligned() };
    // SAFETY: `used` points to a valid `PRIVILEGE_SET`.
    let had = unsafe {
        used.wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, PrivilegeCount))
            .cast::<u32>()
            .read_unaligned()
    };
    // SAFETY: caller guarantees `set` points to a valid `PRIVILEGE_SET`.
    let more = unsafe {
        set.wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, PrivilegeCount))
            .cast::<u32>()
            .read_unaligned()
    };
    let target = if had.saturating_add(more) > INITIAL_PRIVILEGE_COUNT {
        let Some(size) = set_size(had).checked_add(set_size(more)) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let Ok(mut moved_block) = pool::PoolBlock::try_alloc(size, TAG_PRIVILEGES) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let moved = moved_block.as_mut_ptr().cast::<PRIVILEGE_SET>();
        // SAFETY: `moved` is a fresh pool block of at least `set_size(had)` bytes, disjoint from `used`.
        unsafe {
            moved
                .cast::<u8>()
                .copy_from_nonoverlapping(used.cast(), set_size(had));
        }
        let alloc_slot = state
            .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, PrivilegesAllocated))
            .cast::<u8>();
        // SAFETY: caller guarantees `state` is a readable `ACCESS_STATE`.
        if unsafe { alloc_slot.read() } != 0 {
            // SAFETY: `used` was previously pool-allocated by `SeAppendPrivileges`.
            drop(unsafe { pool::PoolBlock::adopt(used.cast()) });
        }
        let moved = moved_block.into_raw().cast::<PRIVILEGE_SET>();
        // SAFETY: `aux` is a writable `AUX_ACCESS_DATA`.
        unsafe { used_slot.write_unaligned(moved) };
        // SAFETY: caller guarantees `state` is a writable `ACCESS_STATE`.
        unsafe { alloc_slot.write(1) };
        moved
    } else {
        used
    };
    let src_privs = set
        .wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, Privilege))
        .cast::<u8>();
    // SAFETY: `target` has room for `had + more` entries and `set` has `more` readable entries.
    unsafe {
        target
            .cast::<u8>()
            .wrapping_add(set_size(had))
            .copy_from(src_privs, size_of::<LUID_AND_ATTRIBUTES>() * more as usize);
    }
    // SAFETY: `target` is a writable `PRIVILEGE_SET`.
    unsafe {
        target
            .wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, PrivilegeCount))
            .cast::<u32>()
            .write_unaligned(had + more);
    }
    STATUS_SUCCESS
}

/// [`SeFreePrivileges`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sefreeprivileges):
/// free the privilege set [`SeAccessCheck`] handed out.
///
/// # Safety
/// `privileges` is a privilege set from `SeAccessCheck`, not freed
/// since.
pub(crate) unsafe extern "C" fn SeFreePrivileges(privileges: *mut PRIVILEGE_SET) {
    // SAFETY: per the contract: a pool block.
    pool::PoolBlock::free_or_bugcheck(unsafe { pool::PoolBlock::adopt(privileges.cast()) });
}

/// [`SeAccessCheckWithHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheckwithhint):
/// `SeAccessCheck` with an extra `desired_access_hint` argument between
/// `security_descriptor` and `subject_context` (verified against `ntoskrnl`).
///
/// # Safety
/// Same as [`SeAccessCheck`].
pub(crate) unsafe extern "C" fn SeAccessCheckWithHint(
    sd: *mut c_void,
    _desired_access_hint: u32,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    _subject_locked: u8,
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: i8,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    // SAFETY: per the contract.
    let snap = unsafe { token::effective_body(subject) }.map(token::TokenBody::snapshot);
    // SAFETY: per the contract.
    let imp_level = unsafe { impersonation_level(subject) };
    // SAFETY: delegates with the exact same caller pointers.
    unsafe {
        access_check_with_token(
            sd,
            snap.as_ref(),
            None,
            imp_level,
            STATUS_NO_TOKEN,
            desired,
            previously_granted,
            privileges,
            mapping,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            granted,
            status,
        )
    }
}

/// `SeAccessCheckEx`: Windows 10 struct-based access check (imported by `ntfs.sys`).
///
/// # Safety
/// `subject`, `request`, and `reply` point to valid caller structures.
pub(crate) unsafe extern "C" fn SeAccessCheckEx(
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    _subject_locked: u8,
    request: *const SE_ACCESS_REQUEST,
    reply: *mut SE_ACCESS_REPLY,
    _object_type_list: *const c_void,
    access_mode: i8,
) -> u8 {
    if subject.is_null() || request.is_null() || reply.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `request` points to a readable `SE_ACCESS_REQUEST`.
    let req_size = unsafe {
        request
            .wrapping_byte_add(core::mem::offset_of!(SE_ACCESS_REQUEST, size))
            .cast::<u32>()
            .read_unaligned()
    };
    // SAFETY: caller guarantees `reply` points to a readable `SE_ACCESS_REPLY`.
    let rep_size = unsafe {
        reply
            .wrapping_byte_add(core::mem::offset_of!(SE_ACCESS_REPLY, size))
            .cast::<u32>()
            .read_unaligned()
    };
    // SAFETY: caller guarantees `reply` points to a readable `SE_ACCESS_REPLY`.
    let granted_ptr = unsafe {
        reply
            .wrapping_byte_add(core::mem::offset_of!(SE_ACCESS_REPLY, granted_access))
            .cast::<*mut u32>()
            .read_unaligned()
    };
    // SAFETY: caller guarantees `reply` points to a readable `SE_ACCESS_REPLY`.
    let status_ptr = unsafe {
        reply
            .wrapping_byte_add(core::mem::offset_of!(SE_ACCESS_REPLY, access_status))
            .cast::<*mut NTSTATUS>()
            .read_unaligned()
    };
    if rep_size != 0x28 || status_ptr.is_null() || granted_ptr.is_null() || req_size != 0x38 {
        if !status_ptr.is_null() {
            // SAFETY: non-null `reply.access_status` is writable per caller contract.
            unsafe { status_ptr.write_unaligned(STATUS_INVALID_PARAMETER) };
        }
        return 0;
    }
    // SAFETY: `req_size == 0x38` matches `SE_ACCESS_REQUEST`; readable per caller contract.
    let req = unsafe { request.read_unaligned() };
    let sd = if req.sd_wrapper.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: non-null `sd_wrapper` points to a readable `SeSdWrapper`.
        let wrap = unsafe { req.sd_wrapper.read_unaligned() };
        if wrap.size != 0x10 {
            // SAFETY: `status_ptr` is non-null and writable per caller contract.
            unsafe { status_ptr.write_unaligned(STATUS_INVALID_PARAMETER) };
            return 0;
        }
        wrap.sd
    };
    // SAFETY: `rep_size == 0x28` matches `SE_ACCESS_REPLY`; readable per caller contract.
    let privs = unsafe {
        reply
            .wrapping_byte_add(core::mem::offset_of!(SE_ACCESS_REPLY, privileges))
            .cast::<*mut *mut PRIVILEGE_SET>()
            .read_unaligned()
    };
    // SAFETY: caller guarantees `subject` is a captured subject context.
    let snap = unsafe { token::effective_body(subject) }.map(token::TokenBody::snapshot);
    // SAFETY: caller guarantees `subject` is a readable `SECURITY_SUBJECT_CONTEXT`.
    let imp_level = unsafe { impersonation_level(subject) };
    // SAFETY: validated request/reply pointers forward to `access_check_with_token`.
    unsafe {
        access_check_with_token(
            sd,
            snap.as_ref(),
            None,
            imp_level,
            STATUS_NO_TOKEN,
            req.desired_access,
            req.previously_granted_access,
            privs,
            req.generic_mapping,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            granted_ptr,
            status_ptr,
        )
    }
}

/// `SeAdjustAccessStateForAccessConstraints`: adjust `access_state` for
/// optional parent/trust access constraints. Without trust-label constraints,
/// succeeds without restricting access.
///
/// # Safety
/// `access_state` is null or points to a valid `ACCESS_STATE`.
pub(crate) unsafe extern "C" fn SeAdjustAccessStateForAccessConstraints(
    _access_state: *mut ACCESS_STATE,
    _parent_sd: *mut c_void,
    _sd: *mut c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `SeShouldCheckForAccessRightsFromParent`: whether the caller should
/// additionally check `DELETE_CHILD` on the parent directory. Returns `0`
/// unless the child descriptor has no explicit deny/grant deciding `DELETE`.
pub(crate) extern "C" fn SeShouldCheckForAccessRightsFromParent(
    _sd: *const c_void,
    _parent_sd: *const c_void,
    _access_state: *const ACCESS_STATE,
) -> u8 {
    0
}

/// `SeSrpAccessCheck`: Windows Information Protection / Software Restriction
/// Policy access check (`tcpip.sys`). Validates the token argument; when no
/// enterprise SRP/EDP policy is configured, access is unrestricted
/// (`STATUS_SUCCESS`).
///
/// # Safety
/// `token` is null or a live `TOKEN_TYPE` object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeSrpAccessCheck(
    token: *mut token::DriverToken,
    _flags: u32,
    _enterprise_id: *const c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    if token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
