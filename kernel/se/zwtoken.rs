//! Tokens by handle: NT system services for opening, duplicating, querying,
//! modifying, filtering, comparing, and creating access tokens.
//!
//! Every raw caller pointer is wrapped into a `Caller*` handle at the
//! `svc::nt` boundary thunk (`register_services!`), so this entire module is
//! enforced 100% safe Rust via `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]

use super::token;
use crate::ob::handle::{self, Granted, NoAccess, Right};
use crate::ob::object::{self, ObRef};
use crate::svc::capture::{
    self, PrivilegeSetSpec, Requestor, TokenGroupsSpec, TokenPrivilegesSpec, UserCounted,
    UserCountedInOut, UserIn, UserInBuf, UserOut, UserOutBuf, UserSelfDelimited, fields,
};
use core::mem::size_of;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::se::{
    LUID, LUID_AND_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_DEFAULT_DACL, TOKEN_OWNER,
    TOKEN_PRIMARY_GROUP,
};
use nk_ntabi::status::*;
use nk_se::information::{class_known, token_information_buffer};
use nk_se::token::TokenType;

crate::define_right!(token::TokenBody =>
    pub(super) struct TokenDuplicate = 0x0002;
    pub(super) struct TokenQuery = 0x0008;
    pub(super) struct TokenQuerySource = 0x0010;
    pub(super) struct TokenAdjustPrivileges = 0x0020;
    pub(super) struct TokenAdjustGroups = 0x0040;
    pub(super) struct TokenAdjustDefault = 0x0080;
    pub(super) struct TokenAdjustSessionId = 0x0100;
);

/// Capability-typed token lookup supporting Windows 10 token pseudo-handles
/// (`-4` = current process token, `-5` = current thread token, `-6` = effective
/// token) (`OB-15`, `SVC-7`).
pub(super) fn lookup_token<R: Right<token::TokenBody>>(
    handle: Handle,
    rq: &Requestor<'_>,
) -> Result<Granted<token::TokenBody, R>, NTSTATUS> {
    // Windows 10 token pseudo-handles (`-4`/`-5`/`-6`) grant ONLY
    // `TOKEN_QUERY | TOKEN_QUERY_SOURCE` (`0x0018`), never adjust/duplicate
    // rights (SEC-4).
    const PSEUDO_GRANTED: u32 = 0x0018;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let raw = handle.as_usize() as isize;
    if matches!(raw, -6..=-4) {
        if rq.is_user() {
            let mapped = object::TOKEN_TYPE.resolve_access(R::MASK & !MAXIMUM_ALLOWED);
            if (mapped & !PSEUDO_GRANTED) != 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
        }
        let tok = match raw {
            -4 => crate::ps::process::CurrentProcess::get()
                .and_then(|p| p.primary_token())
                .ok_or(STATUS_NO_TOKEN)?,
            -5 => crate::ke::thread::CurrentThread::get()
                .and_then(|t| t.impersonation_token())
                .map(|(t, _)| t)
                .ok_or(STATUS_NO_TOKEN)?,
            -6 => crate::ke::thread::CurrentThread::get()
                .and_then(|t| t.effective_token())
                .map(|(t, _)| t)
                .ok_or(STATUS_NO_TOKEN)?,
            _ => unreachable!(),
        };
        return Ok(Granted::from_authorized(
            tok,
            handle::Information {
                granted: PSEUDO_GRANTED,
                attributes: nk_ob::handles::Attributes::default(),
            },
        ));
    }
    handle::lookup::<token::TokenBody, R>(handle, rq)
}

/// Open a creation handle for a brand-new token object `token`, granting the
/// caller's requested access (generic-mapped) without re-checking against any
/// restrictive explicit SD just placed on the new token, matching Windows
/// `ObInsertObject` creation-handle semantics.
pub(super) fn open_created(
    rq: &Requestor<'_>,
    token: &ObRef<token::TokenBody>,
    access: u32,
    attributes: u32,
    opened: UserOut<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    let granted = object::TOKEN_TYPE.resolve_access(access);
    let kernel_handle = handle::is_kernel_handle_open(rq.raw_mode(), attributes);
    let h = handle::open_typed(
        token,
        granted,
        nk_ob::handles::Attributes {
            inherit: (attributes & nk_ntabi::ob::OBJ_INHERIT) != 0,
            protect_from_close: (attributes & nk_ntabi::ob::OBJ_PROTECT_CLOSE) != 0,
        },
        kernel_handle,
    )?;
    if let Err(err) = opened.write(h) {
        let _ = handle::close_for(h.as_u64(), rq.handle_mode());
        return Err(err);
    }
    Ok(STATUS_SUCCESS)
}

/// A handle to `token` with `access` and the attributes given, written
/// to `opened`. Enforces `SeAccessCheck` for `UserMode` callers via
/// `ObOpenObjectByPointer`.
pub(super) fn open(
    rq: &Requestor<'_>,
    token: &ObRef<token::TokenBody>,
    access: u32,
    attributes: u32,
    opened: UserOut<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    let h = handle::open_object_by_ref(token, attributes, access, rq.raw_mode())?;
    if let Err(err) = opened.write(h) {
        let _ = handle::close_for(h.as_u64(), rq.handle_mode());
        return Err(err);
    }
    Ok(STATUS_SUCCESS)
}

/// [`ZwOpenProcessTokenEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenprocesstokenex):
/// a handle to the primary token of the process a handle names.
pub fn open_process_token_ex(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
    token_handle: UserOut<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let (process, info) = handle::reference_typed::<crate::ps::process::Process>(
        process_handle,
        0,
        rq.handle_mode(),
    )?;
    if rq.is_user()
        && (info.granted & (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)) == 0
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    let primary = crate::ps::process::primary_token_of(&process).ok_or(STATUS_NO_TOKEN)?;
    open(
        rq,
        &primary,
        desired_access,
        handle_attributes,
        token_handle,
    )
}

/// [`ZwDuplicateToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicatetoken):
/// a new token that is a copy of the one a handle names, of the type
/// asked, and a handle to it.
pub fn duplicate_token(
    rq: &Requestor<'_>,
    existing_handle: Handle,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    effective_only: u8,
    token_type: u32,
    new_handle: UserOut<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    let new_type = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    let oa = object_attributes.capture_oa()?;
    let (attributes, requested) = match oa.as_ref() {
        Some(oa) => (oa.attributes(), oa.qos().map(|q| q.ImpersonationLevel)),
        None => (0, None),
    };
    let sd = crate::se::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TOKEN_TYPE.generic_mapping_copy(),
        rq.mode(),
    )?;
    let source = lookup_token::<TokenDuplicate>(existing_handle, rq)?;
    let granted = source.granted_access();
    let level = source
        .token()
        .duplicate_level(new_type, requested)
        .map_err(|_| STATUS_BAD_IMPERSONATION_LEVEL)?;
    let held = source
        .duplicate(new_type, level, effective_only != 0)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !crate::ob::security::set_typed(&held, sd_bytes)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let access = if desired_access == 0 {
        granted
    } else {
        desired_access
    };
    open_created(rq, &held, access, attributes, new_handle)
}

/// [`ZwQueryInformationToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryinformationtoken):
/// what the token a handle names answers for `class`, in the caller's
/// buffer (`nk_se::information::token_information_buffer`).
pub fn query_information_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    class: u32,
    mut buffer: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    if !class_known(class) {
        if crate::kd::trace_miss() && rq.is_kernel() {
            kprintln!("se-miss: ZwQueryInformationToken(class={class}) -> InvalidInfoClass");
        }
        return Err(STATUS_INVALID_INFO_CLASS);
    }
    let source = if class == 7 {
        lookup_token::<TokenQuerySource>(token_handle, rq)?.into_inner()
    } else {
        lookup_token::<TokenQuery>(token_handle, rq)?.into_inner()
    };
    if class == 12
    /* TokenSessionId */
    {
        let sid = source.session_id().to_le_bytes();
        return_length.write(sid.len() as u32)?;
        if sid.len() > length as usize {
            return Ok(STATUS_BUFFER_TOO_SMALL);
        }
        buffer.copy_from_slice(&sid)?;
        return Ok(STATUS_SUCCESS);
    }
    let snap = source.snapshot();
    match token_information_buffer(&snap, class, buffer.addr() as u64) {
        Err(nk_se::information::QueryError::NotFound) => Err(STATUS_NOT_FOUND),
        Err(nk_se::information::QueryError::InvalidInfoClass) => Err(STATUS_INVALID_INFO_CLASS),
        Ok(answer) => {
            return_length.write(answer.len() as u32)?;
            if answer.len() > length as usize {
                Ok(STATUS_BUFFER_TOO_SMALL)
            } else {
                buffer.copy_from_slice(&answer)?;
                Ok(STATUS_SUCCESS)
            }
        }
    }
}

/// `NtQuerySecurityAttributesToken`: NK does not attach security attributes
/// to tokens.
pub fn query_security_attributes_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    attributes: UserInBuf<'_>,
    number_of_attributes: u32,
    mut buffer: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let _ = lookup_token::<TokenQuery>(token_handle, rq)?;
    if attributes.is_null() && number_of_attributes == 0 {
        const EMPTY_LEN: u32 = 16;
        return_length.write_opt(EMPTY_LEN)?;
        if length < EMPTY_LEN {
            return Ok(STATUS_BUFFER_TOO_SMALL);
        }
        let mut out = [0u8; EMPTY_LEN as usize];
        out[0..2].copy_from_slice(&1u16.to_le_bytes()); // Version = 1
        buffer.copy_from_slice(&out)?;
        return Ok(STATUS_SUCCESS);
    }
    return_length.write_opt(0u32)?;
    Ok(STATUS_NOT_FOUND)
}

/// `NtOpenProcessToken`: open the primary token of `process_handle`.
pub fn open_process_token(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    token_handle: UserOut<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    open_process_token_ex(rq, process_handle, desired_access, 0, token_handle)
}

/// `NtOpenThreadToken`: open the impersonation token of `thread_handle`.
pub fn open_thread_token(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    desired_access: u32,
    open_as_self: u8,
    token_handle: UserOut<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    super::impersonate::open_thread_token_ex(
        rq,
        thread_handle,
        desired_access,
        open_as_self,
        0,
        token_handle,
    )
}

/// `NtAdjustPrivilegesToken`: enable or disable privileges held by `token_handle`.
pub fn adjust_privileges_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    disable_all_privileges: u8,
    new_state: UserCounted<'_, TokenPrivilegesSpec>,
    buffer_length: u32,
    mut previous_state: UserOutBuf<'_>,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    const STATUS_NOT_ALL_ASSIGNED: NTSTATUS = 0x0000_0106;
    const MAX_PRIVS: usize = 64;

    let base = lookup_token::<NoAccess>(token_handle, rq)?;
    let source = base.check::<TokenAdjustPrivileges>(rq)?;
    let source = if !previous_state.is_null() {
        source.check::<TokenQuery>(rq)?.into_inner()
    } else {
        source.into_inner()
    };

    let mut reqs: alloc::vec::Vec<(u64, u32)> = alloc::vec::Vec::new();
    if disable_all_privileges == 0 {
        let entries = new_state
            .capture_entries(MAX_PRIVS)?
            .ok_or(STATUS_INVALID_PARAMETER)?;
        for la in entries {
            let luid = u64::from(la.Luid.LowPart) | (u64::from(la.Luid.HighPart as u32) << 32);
            reqs.push((luid, la.Attributes));
        }
    }

    let prev_cap = (!previous_state.is_null()).then_some(buffer_length);
    let ((prev, all_assigned), needed) =
        match source.adjust_privileges(disable_all_privileges != 0, &reqs, prev_cap) {
            token::AdjustPrivilegesOutcome::Applied(res, needed) => (res, needed),
            token::AdjustPrivilegesOutcome::BufferTooSmall(needed) => {
                return_length.write_opt(needed)?;
                return Ok(STATUS_BUFFER_TOO_SMALL);
            }
        };

    return_length.write_opt(needed)?;
    if !previous_state.is_null() {
        if buffer_length < needed {
            return Ok(STATUS_BUFFER_TOO_SMALL);
        }
        previous_state.write(prev.len() as u32)?;
        for (i, &(luid, attrs)) in prev.iter().enumerate() {
            let la = LUID_AND_ATTRIBUTES {
                Luid: LUID {
                    LowPart: luid as u32,
                    HighPart: (luid >> 32) as i32,
                },
                Attributes: attrs,
            };
            previous_state.write_at(4 + i * size_of::<LUID_AND_ATTRIBUTES>(), la)?;
        }
    }
    Ok(if all_assigned {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_ALL_ASSIGNED
    })
}

/// `NtSetInformationToken`: update mutable token fields.
pub fn set_information_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    token_information_class: u32,
    token_information: UserInBuf<'_>,
    token_information_length: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    const TOKEN_OWNER: u32 = 4;
    const TOKEN_PRIMARY_GROUP: u32 = 5;
    const TOKEN_DEFAULT_DACL: u32 = 6;
    const TOKEN_SESSION_ID: u32 = 12;
    const TOKEN_SESSION_REFERENCE: u32 = 14;
    const TOKEN_AUDIT_POLICY: u32 = 16;
    const TOKEN_ORIGIN: u32 = 17;
    const TOKEN_LINKED_TOKEN: u32 = 19;
    const TOKEN_VIRTUALIZATION_ALLOWED: u32 = 23;
    const TOKEN_VIRTUALIZATION_ENABLED: u32 = 24;
    const TOKEN_INTEGRITY_LEVEL: u32 = 25;
    const TOKEN_UI_ACCESS: u32 = 26;
    const TOKEN_MANDATORY_POLICY: u32 = 27;

    let mode = rq.raw_mode();
    let base = lookup_token::<NoAccess>(token_handle, rq)?;
    match token_information_class {
        TOKEN_SESSION_ID => {
            let source = base.check::<TokenAdjustSessionId>(rq)?;
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if token_information_length < 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let sid = token_information.read::<u32>()?;
            source.set_session_id(sid);
            Ok(STATUS_SUCCESS)
        }
        TOKEN_MANDATORY_POLICY => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if token_information_length < 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let policy = token_information.read::<u32>()?;
            if (policy & !0x3) != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            source.set_mandatory_policy(policy);
            Ok(STATUS_SUCCESS)
        }
        TOKEN_UI_ACCESS => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if token_information_length < 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = token_information.read::<u32>()?;
            source.set_ui_access(u32::from(val != 0));
            Ok(STATUS_SUCCESS)
        }
        TOKEN_VIRTUALIZATION_ENABLED => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if token_information_length < 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = token_information.read::<u32>()?;
            source.set_virtualization_enabled(u32::from(val != 0));
            Ok(STATUS_SUCCESS)
        }
        TOKEN_ORIGIN => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if token_information_length < 8 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let origin = token_information.read::<u64>()?;
            source.set_origin(origin);
            Ok(STATUS_SUCCESS)
        }
        TOKEN_VIRTUALIZATION_ALLOWED => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if token_information_length < 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = token_information.read::<u32>()?;
            source.set_virtualization_allowed(u32::from(val != 0));
            Ok(STATUS_SUCCESS)
        }
        TOKEN_INTEGRITY_LEVEL => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if token_information_length < 16 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let label = token_information.capture::<SID_AND_ATTRIBUTES>()?;
            let sid_buf = label.nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID, rq);
            if sid_buf.is_null() {
                return Err(STATUS_INVALID_SID);
            }
            let sid = sid_buf.capture_sid()?;
            if sid.len() != 12 || nk_se::sid::authority(&sid) != [0, 0, 0, 0, 0, 16] || sid[1] != 1
            {
                return Err(STATUS_INVALID_SID);
            }
            let new_rid = u32::from_le_bytes([sid[8], sid[9], sid[10], sid[11]]);
            let allow_raise = !rq.is_user()
                || super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_RELABEL_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) != 0
                || super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) != 0;
            if !source.try_set_integrity_rid(new_rid, allow_raise) {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            Ok(STATUS_SUCCESS)
        }
        TOKEN_OWNER => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if token_information_length < size_of::<TOKEN_OWNER>() as u32 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let owner_cap = token_information.capture::<TOKEN_OWNER>()?;
            let sid_buf = owner_cap.nested_user_self_delimited(fields::TOKEN_OWNER_SID, rq);
            if sid_buf.is_null() {
                return Err(STATUS_INVALID_OWNER);
            }
            let sid = sid_buf.capture_sid()?;
            let snap = source.snapshot();
            if rq.is_user()
                && !snap.may_own(&sid)
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_RESTORE_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_INVALID_OWNER);
            }
            source.set_owner(sid);
            Ok(STATUS_SUCCESS)
        }
        TOKEN_PRIMARY_GROUP => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if token_information_length < size_of::<TOKEN_PRIMARY_GROUP>() as u32 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let pg_cap = token_information.capture::<TOKEN_PRIMARY_GROUP>()?;
            let sid_buf = pg_cap.nested_user_self_delimited(fields::TOKEN_PRIMARY_GROUP_SID, rq);
            if sid_buf.is_null() {
                return Err(STATUS_INVALID_PRIMARY_GROUP);
            }
            let sid = sid_buf.capture_sid()?;
            source.set_primary_group(sid);
            Ok(STATUS_SUCCESS)
        }
        TOKEN_DEFAULT_DACL => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if token_information_length < size_of::<TOKEN_DEFAULT_DACL>() as u32 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let dacl_cap = token_information.capture::<TOKEN_DEFAULT_DACL>()?;
            let acl_buf = dacl_cap.nested_user_self_delimited(fields::TOKEN_DEFAULT_DACL_ACL, rq);
            let dacl = if acl_buf.is_null() {
                None
            } else {
                Some(acl_buf.capture_acl()?)
            };
            source.set_default_dacl(dacl);
            Ok(STATUS_SUCCESS)
        }
        TOKEN_SESSION_REFERENCE => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if token_information_length < 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = token_information.read::<u32>()?;
            source.set_session_reference(val);
            Ok(STATUS_SUCCESS)
        }
        TOKEN_LINKED_TOKEN => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_CREATE_TOKEN_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if token_information_length < 8 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let raw_handle = token_information.read::<u64>()?;
            let linked_h = Handle::from_u64(raw_handle);
            if linked_h.is_null() {
                source.set_linked_token(None);
            } else {
                let linked = lookup_token::<TokenQuery>(linked_h, rq)?.into_inner();
                source.set_linked_token(Some(linked));
            }
            Ok(STATUS_SUCCESS)
        }
        TOKEN_AUDIT_POLICY => {
            let source = base.check::<TokenAdjustDefault>(rq)?;
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if token_information_length == 0 {
                source.set_audit_policy(None);
            } else {
                let len = token_information_length as usize;
                if len > 64 * 1024 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let bytes = token_information.capture_bytes(len)?;
                source.set_audit_policy(Some(bytes));
            }
            Ok(STATUS_SUCCESS)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

/// `NtCompareTokens`: compare two tokens for security equivalence.
pub fn compare_tokens(
    rq: &Requestor<'_>,
    first_token_handle: Handle,
    second_token_handle: Handle,
    equal: UserOut<'_, u8>,
) -> Result<NTSTATUS, NTSTATUS> {
    if equal.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let a = lookup_token::<TokenQuery>(first_token_handle, rq)?;
    let b = lookup_token::<TokenQuery>(second_token_handle, rq)?;
    let ta = a.snapshot();
    let tb = b.snapshot();
    let same = ta.user == tb.user
        && ta.session_id == tb.session_id
        && ta.groups == tb.groups
        && ta.privileges == tb.privileges
        && ta.is_restricted() == tb.is_restricted()
        && ta.restricted_sids == tb.restricted_sids
        && ta.write_restricted == tb.write_restricted;
    equal.write(u8::from(same))?;
    Ok(STATUS_SUCCESS)
}

/// `NtPrivilegeCheck`: check whether `client_token` holds the privileges
/// requested in `required_privileges` and write `1`/`0` to `result`.
pub fn privilege_check(
    rq: &Requestor<'_>,
    client_token: Handle,
    required_privileges: UserCountedInOut<'_, PrivilegeSetSpec>,
    result: UserOut<'_, u8>,
) -> Result<NTSTATUS, NTSTATUS> {
    if result.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let tok_ref = lookup_token::<TokenQuery>(client_token, rq)?;
    let Some((hdr, entries, mut out_entries)) =
        required_privileges.capture_entries_for_write(64)?
    else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let count = entries.len();
    let any_mode = (hdr.control & 1) == 0; // PRIVILEGE_SET_ALL_NECESSARY = 1
    let mut matched = 0usize;
    for (i, mut entry) in entries.into_iter().enumerate() {
        let luid = (u64::from(entry.Luid.HighPart as u32) << 32) | u64::from(entry.Luid.LowPart);
        if tok_ref.privilege_enabled(luid) {
            matched += 1;
            entry.Attributes |= 0x8000_0000; // SE_PRIVILEGE_USED_FOR_ACCESS
            let _ = out_entries.write_at(i * size_of::<LUID_AND_ATTRIBUTES>(), entry);
        }
    }
    let ok = if count == 0 {
        true
    } else if any_mode {
        matched > 0
    } else {
        matched == count
    };
    result.write(u8::from(ok))?;
    Ok(STATUS_SUCCESS)
}

/// `NtFilterToken`: create a filtered duplicate of `existing_token_handle`.
pub fn filter_token(
    rq: &Requestor<'_>,
    existing_token_handle: Handle,
    flags: u32,
    sids_to_disable: UserCounted<'_, TokenGroupsSpec>,
    privileges_to_delete: UserCounted<'_, TokenPrivilegesSpec>,
    restricted_sids: UserCounted<'_, TokenGroupsSpec>,
    new_token_handle: UserOut<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    if new_token_handle.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let tok_ref = lookup_token::<TokenDuplicate>(existing_token_handle, rq)?;
    let granted = tok_ref.granted_access();
    if (flags & !token::FILTER_VALID_FLAGS) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut restricted_list: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    if let Some(entries) = restricted_sids.capture_entries(1024)? {
        for entry in entries {
            let sid = entry
                .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID, rq)
                .capture_sid()?;
            if restricted_list.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            restricted_list.push(sid);
        }
    }
    if (flags & token::FILTER_WRITE_RESTRICTED) != 0 && restricted_list.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut disable_list: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    if let Some(entries) = sids_to_disable.capture_entries(1024)? {
        for entry in entries {
            let sid_buf = entry.nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID, rq);
            if sid_buf.is_null() {
                continue;
            }
            let sid = sid_buf.capture_sid()?;
            if disable_list.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            disable_list.push(sid);
        }
    }
    let mut delete_privs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    if let Some(entries) = privileges_to_delete.capture_entries(1024)? {
        for la in entries {
            let luid = u64::from(la.Luid.LowPart) | (u64::from(la.Luid.HighPart as u32) << 32);
            if delete_privs.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            delete_privs.push(luid);
        }
    }
    let new_body = tok_ref.filter(flags, &disable_list, &delete_privs, &restricted_list)?;
    open_created(rq, &new_body, granted, 0, new_token_handle)
}

/// `NtCreateToken`: create a new primary or impersonation access token.
#[allow(clippy::too_many_arguments)]
pub fn create_token<'s>(
    rq: &'s Requestor<'s>,
    token_handle: UserOut<'s, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    token_type: u32,
    authentication_id: UserIn<'s, LUID>,
    expiration_time: UserIn<'s, i64>,
    user: UserInBuf<'s>,
    groups: UserCounted<'s, TokenGroupsSpec>,
    privileges: UserCounted<'s, TokenPrivilegesSpec>,
    owner: UserInBuf<'s>,
    primary_group: UserInBuf<'s>,
    default_dacl: UserInBuf<'s>,
    source: UserInBuf<'s>,
) -> Result<NTSTATUS, NTSTATUS> {
    let absent = capture::Unsupported::absent();
    create_token_ex(
        rq,
        token_handle,
        desired_access,
        object_attributes,
        token_type,
        authentication_id,
        expiration_time,
        user,
        groups,
        privileges,
        absent,
        absent,
        absent,
        absent,
        owner,
        primary_group,
        default_dacl,
        source,
    )
}

/// `NtCreateTokenEx`: extended token creation (`lsasrv.dll`).
#[allow(clippy::too_many_arguments)]
pub fn create_token_ex<'s>(
    rq: &'s Requestor<'s>,
    token_handle: UserOut<'s, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    token_type: u32,
    authentication_id: UserIn<'s, LUID>,
    expiration_time: UserIn<'s, i64>,
    user: UserInBuf<'s>,
    groups: UserCounted<'s, TokenGroupsSpec>,
    privileges: UserCounted<'s, TokenPrivilegesSpec>,
    user_attributes: capture::Unsupported,
    device_attributes: capture::Unsupported,
    device_groups: capture::Unsupported,
    mandatory_policy: capture::Unsupported,
    owner: UserInBuf<'s>,
    primary_group: UserInBuf<'s>,
    default_dacl: UserInBuf<'s>,
    _source: UserInBuf<'s>,
) -> Result<NTSTATUS, NTSTATUS> {
    user_attributes.reject_if_present()?;
    device_attributes.reject_if_present()?;
    device_groups.reject_if_present()?;
    mandatory_policy.reject_if_present()?;
    if token_handle.is_null()
        || authentication_id.is_null()
        || expiration_time.is_null()
        || user.is_null()
        || groups.is_null()
        || privileges.is_null()
        || primary_group.is_null()
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if rq.is_user()
        && super::access::SeSinglePrivilegeCheck(
            LUID {
                LowPart: nk_se::token::SE_CREATE_TOKEN_PRIVILEGE as u32,
                HighPart: 0,
            },
            rq.raw_mode(),
        ) == 0
    {
        return Err(STATUS_PRIVILEGE_NOT_HELD);
    }
    let ttype = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return Err(STATUS_INVALID_PARAMETER_4),
    };
    let oa = object_attributes.capture_oa()?;
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let imp_level = oa
        .as_ref()
        .and_then(|a| a.qos())
        .map_or(nk_se::token::SECURITY_IMPERSONATION, |q| {
            q.ImpersonationLevel
        });
    let captured_sd = match oa.as_ref() {
        Some(a) => a.security_descriptor()?,
        None => None,
    };
    let l = authentication_id.read()?;
    let auth_luid = (u64::from(l.HighPart as u32) << 32) | u64::from(l.LowPart);
    let exp = expiration_time.read()?;

    let user_entry = user.capture::<SID_AND_ATTRIBUTES>()?;
    let user_attrs = user_entry.Attributes;
    let user_sid = user_entry
        .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID, rq)
        .capture_sid()?;

    let mut cap_groups = alloc::vec::Vec::new();
    for entry in groups
        .capture_entries(1024)?
        .ok_or(STATUS_INVALID_PARAMETER)?
    {
        let attrs = entry.Attributes;
        let sid = entry
            .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID, rq)
            .capture_sid()?;
        cap_groups.push(nk_se::token::SidAndAttributes {
            sid,
            attributes: attrs,
        });
    }

    let mut cap_privs = alloc::vec::Vec::new();
    for entry in privileges
        .capture_entries(1024)?
        .ok_or(STATUS_INVALID_PARAMETER)?
    {
        let luid = (u64::from(entry.Luid.HighPart as u32) << 32) | u64::from(entry.Luid.LowPart);
        cap_privs.push(nk_se::token::Privilege {
            luid,
            attributes: entry.Attributes,
        });
    }

    let pg_cap = primary_group.capture::<TOKEN_PRIMARY_GROUP>()?;
    let pg_sid = pg_cap
        .nested_user_self_delimited(fields::TOKEN_PRIMARY_GROUP_SID, rq)
        .capture_sid()?;

    let owner_sid = if owner.is_null() {
        user_sid.clone()
    } else {
        let op_cap = owner.capture::<TOKEN_OWNER>()?;
        let op = op_cap.nested_user_self_delimited(fields::TOKEN_OWNER_SID, rq);
        if op.is_null() {
            user_sid.clone()
        } else {
            op.capture_sid()?
        }
    };

    let dacl = if default_dacl.is_null() {
        None
    } else {
        let dp_cap = default_dacl.capture::<TOKEN_DEFAULT_DACL>()?;
        let dp = dp_cap.nested_user_self_delimited(fields::TOKEN_DEFAULT_DACL_ACL, rq);
        if dp.is_null() {
            None
        } else {
            Some(dp.capture_acl()?)
        }
    };

    let tok_id = token::allocate_luid();
    let mod_id = token::allocate_luid();
    let new_tok = nk_se::token::Token {
        user: nk_se::token::SidAndAttributes {
            sid: user_sid,
            attributes: user_attrs,
        },
        groups: cap_groups,
        restricted_sids: alloc::vec::Vec::new(),
        restricted: false,
        write_restricted: false,
        origin: 0,
        mandatory_policy: 1,
        ui_access: 0,
        virtualization_allowed: 0,
        virtualization_enabled: 0,
        is_appcontainer: false,
        package_sid: None,
        privileges: cap_privs,
        owner: owner_sid,
        primary_group: pg_sid,
        default_dacl: dacl,
        token_type: ttype,
        impersonation_level: imp_level,
        token_id: tok_id,
        authentication_id: auth_luid,
        modified_id: mod_id,
        expiration_time: exp,
        session_id: 0,
        dynamic_charged: nk_se::token::DYNAMIC_CHARGE,
        dynamic_available: 0,
    };
    let explicit_parts = captured_sd.map(crate::se::Copies::parts);
    let mapping = super::access::mapping_of_ref(&object::TOKEN_TYPE.generic_mapping_copy());
    let sd = if explicit_parts.is_some() {
        match nk_se::assign::assign_security(&nk_se::assign::Creation {
            parent: None,
            explicit: explicit_parts.as_ref(),
            token: &new_tok,
            is_directory: false,
            mapping,
            kernel_mode: true,
        }) {
            Ok(bytes) => Some(bytes),
            Err(nk_se::assign::AssignError::InvalidOwner) => return Err(STATUS_INVALID_OWNER),
            Err(nk_se::assign::AssignError::PrivilegeNotHeld) => {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            Err(nk_se::assign::AssignError::InvalidAcl) => return Err(STATUS_INVALID_ACL),
        }
    } else {
        None
    };
    let new_body = token::create(new_tok).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !crate::ob::security::set_typed(&new_body, sd_bytes)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let grant = if desired_access == 0 {
        0x000F_01FF // TOKEN_ALL_ACCESS
    } else {
        desired_access
    };
    open_created(rq, &new_body, grant, oa_attrs, token_handle)
}

/// `NtCreateLowBoxToken`: create a LowBox / AppContainer duplicate of
/// `existing_token_handle`.
#[allow(clippy::too_many_arguments)]
pub fn create_low_box_token(
    rq: &Requestor<'_>,
    token_handle: UserOut<'_, Handle>,
    existing_token_handle: Handle,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    package_sid: UserSelfDelimited<'_>,
    capability_count: u32,
    capabilities: capture::Unsupported,
    _handle_count: u32,
    _handles: UserIn<'_, Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    if capability_count != 0 {
        capabilities.reject_if_present()?;
    }
    if token_handle.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let tok_ref = lookup_token::<TokenDuplicate>(existing_token_handle, rq)?;
    let granted = tok_ref.granted_access();
    let oa = object_attributes.capture_oa()?;
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let sd = crate::se::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TOKEN_TYPE.generic_mapping_copy(),
        rq.mode(),
    )?;
    let mut copy = tok_ref.snapshot();
    let parent_id = copy.token_id;
    let orig = tok_ref.origin();
    copy.token_id = token::allocate_luid();
    copy.modified_id = token::allocate_luid();
    if !package_sid.is_null() {
        let pkg = package_sid.capture_sid()?;
        match nk_se::sid::app_container_sid_type(&pkg) {
            nk_se::sid::AppContainerSidType::Parent | nk_se::sid::AppContainerSidType::Child => {}
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
        copy.is_appcontainer = true;
        copy.package_sid = Some(pkg);
        for g in &mut copy.groups {
            if g.sid.as_slice() == nk_se::token::ADMINISTRATORS
                || g.sid.as_slice() == nk_se::token::LOCAL_SYSTEM
                || (g.attributes & nk_se::token::SE_GROUP_OWNER) != 0
            {
                g.attributes &= !(nk_se::token::SE_GROUP_ENABLED | nk_se::token::SE_GROUP_OWNER);
                g.attributes |= nk_se::token::SE_GROUP_USE_FOR_DENY_ONLY;
            }
        }
        copy.privileges
            .retain(|p| matches!(p.luid, 19 | 23 | 25 | 33 | 34));
    }
    let new_body = token::create(copy).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !crate::ob::security::set_typed(&new_body, sd_bytes)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    new_body.set_parent(parent_id, orig);
    let grant = if desired_access == 0 {
        granted
    } else {
        object::TOKEN_TYPE.resolve_access(desired_access)
    };
    open_created(rq, &new_body, grant, oa_attrs, token_handle)
}

/// `NtAdjustGroupsToken`: enable/disable non-mandatory groups in `token_handle`.
pub fn adjust_groups_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    reset_to_default: u8,
    new_state: UserCounted<'_, TokenGroupsSpec>,
    buffer_length: u32,
    mut previous_state: UserOutBuf<'_>,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    const STATUS_NOT_ALL_ASSIGNED: NTSTATUS = 0x0000_0106;
    const MAX_GROUPS: usize = 1024;

    let base = lookup_token::<NoAccess>(token_handle, rq)?;
    let tok_ref = base.check::<TokenAdjustGroups>(rq)?;
    let tok_ref = if !previous_state.is_null() {
        tok_ref.check::<TokenQuery>(rq)?.into_inner()
    } else {
        tok_ref.into_inner()
    };

    let mut reqs: alloc::vec::Vec<(alloc::vec::Vec<u8>, u32)> = alloc::vec::Vec::new();
    if reset_to_default == 0 {
        for entry in new_state
            .capture_entries(MAX_GROUPS)?
            .ok_or(STATUS_INVALID_PARAMETER)?
        {
            let attrs = entry.Attributes;
            let sid = entry
                .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID, rq)
                .capture_sid()?;
            reqs.push((sid, attrs));
        }
    }

    let prev_cap = (!previous_state.is_null()).then_some(buffer_length);
    let ((prev, all_assigned), needed) =
        match tok_ref.adjust_groups(reset_to_default != 0, &reqs, prev_cap) {
            token::AdjustGroupsOutcome::Applied(res, needed) => (res, needed),
            token::AdjustGroupsOutcome::BufferTooSmall(needed) => {
                return_length.write_opt(needed)?;
                return Ok(STATUS_BUFFER_TOO_SMALL);
            }
            token::AdjustGroupsOutcome::Error(st) => return Err(st),
        };

    let header_bytes = 8 + prev.len() * 16;
    return_length.write_opt(needed)?;
    if !previous_state.is_null() {
        if buffer_length < needed {
            return Ok(STATUS_BUFFER_TOO_SMALL);
        }
        let mut out = alloc::vec![0u8; needed as usize];
        out[0..4].copy_from_slice(&(prev.len() as u32).to_le_bytes());
        let base_addr = previous_state.addr();
        let mut sid_off = header_bytes;
        for (i, (sid, attrs)) in prev.iter().enumerate() {
            let entry_off = 8 + i * 16;
            let sid_addr = base_addr.wrapping_add(sid_off);
            out[entry_off..entry_off + 8].copy_from_slice(&(sid_addr as u64).to_le_bytes());
            out[entry_off + 8..entry_off + 12].copy_from_slice(&attrs.to_le_bytes());
            out[sid_off..sid_off + sid.len()].copy_from_slice(sid);
            sid_off += (sid.len() + 3) & !3;
        }
        previous_state.copy_from_slice(&out)?;
    }
    Ok(if all_assigned {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_ALL_ASSIGNED
    })
}

/// `NtGetCachedSigningLevel`: NK does not maintain a code-integrity signing
/// level EA cache; validate the file handle and report `STATUS_NOT_SUPPORTED`.
pub fn get_cached_signing_level(
    rq: &Requestor<'_>,
    file: Handle,
    _flags: UserOut<'_, u32>,
    _signing_level: UserOut<'_, u8>,
    _thumbprint: UserOut<'_, u8>,
    _thumbprint_size: UserOut<'_, u32>,
    _thumbprint_algorithm: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let _ = handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(file, 0, rq.handle_mode())?;
    Ok(STATUS_NOT_SUPPORTED)
}

/// `NtSetCachedSigningLevel`: NK does not maintain a code-integrity signing
/// level cache; report `STATUS_NOT_SUPPORTED` per contract.
pub fn set_cached_signing_level(
    _rq: &Requestor<'_>,
    _flags: u32,
    _input_signing_level: u8,
    _source_files: capture::Unsupported,
    _source_file_count: u32,
    _target_file: Handle,
) -> Result<NTSTATUS, NTSTATUS> {
    Ok(STATUS_NOT_SUPPORTED)
}

/// `NtCompareSigningLevels`: compare two signing levels (`STATUS_SUCCESS` when
/// `first >= second`, else `STATUS_INVALID_IMAGE_HASH`).
pub fn compare_signing_levels(
    _rq: &Requestor<'_>,
    first: u8,
    second: u8,
) -> Result<NTSTATUS, NTSTATUS> {
    Ok(if first >= second {
        STATUS_SUCCESS
    } else {
        0xC000_0428_u32 as i32 // STATUS_INVALID_IMAGE_HASH
    })
}

pub use crate::svc::zw::{ZwDuplicateToken, ZwOpenProcessTokenEx, ZwQueryInformationToken};
