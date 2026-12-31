//! Syscall adapters for the Security Reference Monitor (`security`) subsystem.
//!
//! All 31 `security` system services enter here: every caller pointer is
//! captured/written through the sealed `User*` wrappers before/after
//! calling into the `security` core.

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{access, audit, impersonate, token, zwtoken};
use crate::lib::security::information::{class_known, token_information_buffer};
use crate::lib::security::token::TokenType;
use crate::object::handle::{self, NoAccess};
use crate::security::token::{
    TokenAdjustDefault, TokenAdjustGroups, TokenAdjustPrivileges, TokenAdjustSessionId,
    TokenDuplicate, TokenQuery, TokenQuerySource,
};
use crate::syscall::capture::{
    PrivilegeSetSpec, Requestor, TokenGroupsSpec, TokenPrivilegesSpec, Unsupported, UserCounted,
    UserCountedInOut, UserIn, UserInBuf, UserOut, UserOutBuf, UserSelfDelimited, UserVa, fields,
};
use alloc::vec::Vec;
use core::mem::size_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{GENERIC_MAPPING, Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::se::{
    LUID, LUID_AND_ATTRIBUTES, SECURITY_QUALITY_OF_SERVICE, SID_AND_ATTRIBUTES, TOKEN_DEFAULT_DACL,
    TOKEN_OWNER, TOKEN_PRIMARY_GROUP,
};
use nk_ntabi::status::*;

// ---- Token open, duplicate, query, modify, filter, create ---------------

/// `NtOpenProcessToken`.
pub(crate) fn open_process_token(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    token_handle: UserOut<'_, Handle>,
) -> NtResult {
    open_process_token_ex(rq, process_handle, desired_access, 0, token_handle)
}

/// `NtOpenProcessTokenEx`.
pub(crate) fn open_process_token_ex(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
    token_handle: UserOut<'_, Handle>,
) -> NtResult {
    let (pending, target_pid, granted) =
        zwtoken::open_process_token_core(rq, process_handle, desired_access, handle_attributes)?;
    pending.publish_to(token_handle)?;
    if crate::debug::trace_token() {
        let caller_pid = crate::process::process::current_pid();
        let mode = if rq.is_user() { "user" } else { "kernel" };
        kprintln!(
            "se-token-open: pid={caller_pid} target={target_pid} mode={mode} desired={desired_access:#x} granted={granted:#x}"
        );
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtOpenThreadToken`.
pub(crate) fn open_thread_token(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    desired_access: u32,
    open_as_self: u8,
    token_handle: UserOut<'_, Handle>,
) -> NtResult {
    open_thread_token_ex(
        rq,
        thread_handle,
        desired_access,
        open_as_self,
        0,
        token_handle,
    )
}

/// `NtOpenThreadTokenEx`.
pub(crate) fn open_thread_token_ex(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    desired_access: u32,
    open_as_self: u8,
    handle_attributes: u32,
    token_handle: UserOut<'_, Handle>,
) -> NtResult {
    impersonate::open_thread_token_ex_core(
        rq,
        thread_handle,
        desired_access,
        open_as_self,
        handle_attributes,
        |pending| pending.publish_to(token_handle),
    )
}

/// `NtImpersonateAnonymousToken`.
pub(crate) fn impersonate_anonymous_token(rq: &Requestor<'_>, thread_handle: Handle) -> NtResult {
    impersonate::impersonate_anonymous_token(rq, thread_handle)
}

/// `NtImpersonateThread`.
pub(crate) fn impersonate_thread(
    rq: &Requestor<'_>,
    server_thread_handle: Handle,
    client_thread_handle: Handle,
    security_qos: UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
) -> NtResult {
    if security_qos.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let qos = security_qos.read()?;
    impersonate::impersonate_thread_core(rq, server_thread_handle, client_thread_handle, qos)
}

/// `NtDuplicateToken`.
pub(crate) fn duplicate_token(
    rq: &Requestor<'_>,
    existing_handle: Handle,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    effective_only: u8,
    token_type: u32,
    new_handle: UserOut<'_, Handle>,
) -> NtResult {
    let new_type = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
    };
    let oa = object_attributes.capture_oa()?;
    let pending = zwtoken::duplicate_token_core(
        rq,
        existing_handle,
        desired_access,
        oa,
        effective_only != 0,
        new_type,
    )?;
    pending.publish_to(new_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryInformationToken`.
pub(crate) fn query_information_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    class: u32,
    mut buffer: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if !class_known(class) {
        if crate::debug::trace_miss() && rq.is_kernel() {
            kprintln!("se-miss: ZwQueryInformationToken(class={class}) -> InvalidInfoClass");
        }
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let source = if class == 7 {
        zwtoken::lookup_token::<TokenQuerySource>(token_handle, rq)?.into_inner()
    } else {
        zwtoken::lookup_token::<TokenQuery>(token_handle, rq)?.into_inner()
    };
    if class == 12
    /* TokenSessionId */
    {
        let sid = source.session_id().to_le_bytes();
        return_length.write(4)?;
        if sid.len() > length as usize {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        buffer.copy_from_slice(&sid)?;
        return Ok(NtSuccess::SUCCESS);
    }
    let snap = source.snapshot();
    match token_information_buffer(&snap, class, buffer.addr() as u64) {
        Err(crate::lib::security::information::QueryError::NotFound) => {
            Err(nk_ntabi::nt_err!(STATUS_NOT_FOUND))
        }
        Err(crate::lib::security::information::QueryError::InvalidInfoClass) => {
            Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS))
        }
        Ok(answer) => {
            let answer_len = u32::try_from(answer.len())
                .map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            return_length.write(answer_len)?;
            if answer.len() > length as usize {
                Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL))
            } else {
                buffer.copy_from_slice(&answer)?;
                Ok(NtSuccess::SUCCESS)
            }
        }
    }
}

/// `NtQuerySecurityAttributesToken`.
pub(crate) fn query_security_attributes_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    attributes: UserInBuf<'_>,
    number_of_attributes: u32,
    mut buffer: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let _ = zwtoken::lookup_token::<TokenQuery>(token_handle, rq)?;
    if attributes.is_null() && number_of_attributes == 0 {
        const EMPTY_LEN: u32 = 16;
        return_length.write_opt(EMPTY_LEN)?;
        if length < EMPTY_LEN {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        let mut out = [0u8; EMPTY_LEN as usize];
        if let Some(ver) = out.get_mut(0..2) {
            ver.copy_from_slice(&1u16.to_le_bytes()); // Version = 1
        }
        buffer.copy_from_slice(&out)?;
        return Ok(NtSuccess::SUCCESS);
    }
    return_length.write_opt(0u32)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_FOUND))
}

/// `NtAdjustPrivilegesToken`.
pub(crate) fn adjust_privileges_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    disable_all_privileges: u8,
    new_state: UserCounted<'_, TokenPrivilegesSpec>,
    buffer_length: u32,
    mut previous_state: UserOutBuf<'_>,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    const MAX_PRIVS: usize = 64;

    let base = zwtoken::lookup_token::<NoAccess>(token_handle, rq)?;
    let source = base.check::<TokenAdjustPrivileges>(rq)?;
    let source = if !previous_state.is_null() {
        source.check::<TokenQuery>(rq)?.into_inner()
    } else {
        source.into_inner()
    };

    let mut reqs: Vec<(u64, u32)> = Vec::new();
    if disable_all_privileges == 0 {
        let entries = new_state
            .capture_entries(MAX_PRIVS)?
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        for la in entries {
            let luid =
                u64::from(la.Luid.LowPart) | (u64::from(la.Luid.HighPart.cast_unsigned()) << 32);
            reqs.push((luid, la.Attributes));
        }
    }

    let prev_cap = (!previous_state.is_null()).then_some(buffer_length);
    let ((prev, all_assigned), needed) =
        match source.adjust_privileges(disable_all_privileges != 0, &reqs, prev_cap) {
            token::AdjustPrivilegesOutcome::Applied(res, needed) => (res, needed),
            token::AdjustPrivilegesOutcome::BufferTooSmall(needed) => {
                return_length.write_opt(needed)?;
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
        };

    return_length.write_opt(needed)?;
    if !previous_state.is_null() {
        if buffer_length < needed {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        let prev_count =
            u32::try_from(prev.len()).map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
        previous_state.write(prev_count)?;
        let entry_size = size_of::<LUID_AND_ATTRIBUTES>();
        for (i, &(luid, attrs)) in prev.iter().enumerate() {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "extracts low 32 bits of 64-bit LUID into LUID::LowPart"
            )]
            let low_part = luid as u32;
            let la = LUID_AND_ATTRIBUTES {
                Luid: LUID {
                    LowPart: low_part,
                    HighPart: (luid >> 32) as i32,
                },
                Attributes: attrs,
            };
            let off = i
                .checked_mul(entry_size)
                .and_then(|v| v.checked_add(4))
                .ok_or(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            previous_state.write_at(off, la)?;
        }
    }
    Ok(if all_assigned {
        NtSuccess::SUCCESS
    } else {
        NtSuccess::NOT_ALL_ASSIGNED
    })
}

/// `NtSetInformationToken`.
pub(crate) fn set_information_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    token_information_class: u32,
    token_information: UserInBuf<'_>,
    token_information_length: u32,
) -> NtResult {
    use crate::lib::security::information::{SetDecodeError, TokenSet, TokenSetClass};

    let map_decode_err = |e: SetDecodeError| match e {
        SetDecodeError::InfoLengthMismatch => nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH),
        SetDecodeError::InvalidParameter => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
        SetDecodeError::InvalidSid => nk_ntabi::nt_err!(STATUS_INVALID_SID),
    };

    let base = zwtoken::lookup_token::<NoAccess>(token_handle, rq)?;
    let Some(class) = TokenSetClass::from_raw(token_information_class) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    };
    let source = match class {
        TokenSetClass::SessionId => base.check::<TokenAdjustSessionId>(rq)?.into_inner(),
        _ => base.check::<TokenAdjustDefault>(rq)?.into_inner(),
    };
    rq.require_any_privilege(class.required_any_privilege())?;

    let len = token_information_length as usize;
    if len < class.min_length() {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }

    let op = match class {
        TokenSetClass::SessionId
        | TokenSetClass::MandatoryPolicy
        | TokenSetClass::UiAccess
        | TokenSetClass::VirtualizationEnabled
        | TokenSetClass::Origin
        | TokenSetClass::VirtualizationAllowed
        | TokenSetClass::SessionReference => {
            let mut inline = [0u8; 8];
            let need = class.min_length();
            let slice = inline
                .get_mut(..need)
                .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
            token_information.copy_to_slice(slice)?;
            TokenSet::decode_inline(class, slice).map_err(map_decode_err)?
        }
        TokenSetClass::AuditPolicy => {
            if len == 0 {
                TokenSet::AuditPolicy(None)
            } else if len > crate::lib::security::information::MAX_AUDIT_POLICY_BYTES {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            } else {
                TokenSet::AuditPolicy(Some(token_information.capture_bytes(len)?))
            }
        }
        TokenSetClass::IntegrityLevel => {
            let label = token_information.capture::<SID_AND_ATTRIBUTES>()?;
            let sid_buf = label.nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID);
            if sid_buf.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_SID));
            }
            let sid = sid_buf.capture_sid()?;
            let rid = TokenSet::validate_integrity_sid(&sid).map_err(map_decode_err)?;
            TokenSet::IntegrityLevel { rid }
        }
        TokenSetClass::Owner => {
            let owner_cap = token_information.capture::<TOKEN_OWNER>()?;
            let sid_buf = owner_cap.nested_user_self_delimited(fields::TOKEN_OWNER_SID);
            if sid_buf.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_OWNER));
            }
            TokenSet::Owner(sid_buf.capture_sid()?)
        }
        TokenSetClass::PrimaryGroup => {
            let pg_cap = token_information.capture::<TOKEN_PRIMARY_GROUP>()?;
            let sid_buf = pg_cap.nested_user_self_delimited(fields::TOKEN_PRIMARY_GROUP_SID);
            if sid_buf.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PRIMARY_GROUP));
            }
            TokenSet::PrimaryGroup(sid_buf.capture_sid()?)
        }
        TokenSetClass::DefaultDacl => {
            let dacl_cap = token_information.capture::<TOKEN_DEFAULT_DACL>()?;
            let acl_buf = dacl_cap.nested_user_self_delimited(fields::TOKEN_DEFAULT_DACL_ACL);
            let dacl = if acl_buf.is_null() {
                None
            } else {
                Some(acl_buf.capture_acl()?)
            };
            TokenSet::DefaultDacl(dacl)
        }
        TokenSetClass::LinkedToken => {
            let linked_h = Handle::from_u64(token_information.read::<u64>()?);
            let linked_id = if linked_h.is_null() {
                None
            } else {
                let linked = zwtoken::lookup_token::<TokenQuery>(linked_h, rq)?.into_inner();
                let id = linked.token_id();
                if id == 0 || id == source.token_id() {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
                }
                Some(id)
            };
            TokenSet::LinkedToken(linked_id)
        }
    };

    let allow_raise_integrity = matches!(op, TokenSet::IntegrityLevel { .. })
        && rq.has_any_privilege(&[
            crate::lib::security::token::SE_RELABEL_PRIVILEGE,
            crate::lib::security::token::SE_TCB_PRIVILEGE,
        ]);
    let allow_arbitrary_owner = matches!(op, TokenSet::Owner(_))
        && rq.has_any_privilege(&[
            crate::lib::security::token::SE_RESTORE_PRIVILEGE,
            crate::lib::security::token::SE_TCB_PRIVILEGE,
        ]);
    source.apply_set(op, allow_raise_integrity, allow_arbitrary_owner)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCompareTokens`.
pub(crate) fn compare_tokens(
    rq: &Requestor<'_>,
    first_token_handle: Handle,
    second_token_handle: Handle,
    equal: UserOut<'_, u8>,
) -> NtResult {
    if equal.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let a = zwtoken::lookup_token::<TokenQuery>(first_token_handle, rq)?;
    let b = zwtoken::lookup_token::<TokenQuery>(second_token_handle, rq)?;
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
    Ok(NtSuccess::SUCCESS)
}

/// `NtPrivilegeCheck`.
pub(crate) fn privilege_check(
    rq: &Requestor<'_>,
    client_token: Handle,
    required_privileges: UserCountedInOut<'_, PrivilegeSetSpec>,
    result: UserOut<'_, u8>,
) -> NtResult {
    if result.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let tok_ref = zwtoken::lookup_token::<TokenQuery>(client_token, rq)?;
    let Some((hdr, entries, mut out_entries)) =
        required_privileges.capture_entries_for_write(64)?
    else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let count = entries.len();
    let any_mode = (hdr.control & 1) == 0; // PRIVILEGE_SET_ALL_NECESSARY = 1
    let mut matched = 0usize;
    let entry_size = size_of::<LUID_AND_ATTRIBUTES>();
    for (i, mut entry) in entries.into_iter().enumerate() {
        let luid =
            (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32) | u64::from(entry.Luid.LowPart);
        if tok_ref.privilege_enabled(luid) {
            matched = matched.saturating_add(1);
            entry.Attributes |= 0x8000_0000; // SE_PRIVILEGE_USED_FOR_ACCESS
            if let Some(off) = i.checked_mul(entry_size) {
                out_entries.write_at(off, entry).ok();
            }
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
    Ok(NtSuccess::SUCCESS)
}

/// `NtFilterToken`.
pub(crate) fn filter_token(
    rq: &Requestor<'_>,
    existing_token_handle: Handle,
    flags: u32,
    sids_to_disable: UserCounted<'_, TokenGroupsSpec>,
    privileges_to_delete: UserCounted<'_, TokenPrivilegesSpec>,
    restricted_sids: UserCounted<'_, TokenGroupsSpec>,
    new_token_handle: UserOut<'_, Handle>,
) -> NtResult {
    if new_token_handle.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let tok_ref = zwtoken::lookup_token::<TokenDuplicate>(existing_token_handle, rq)?;
    let granted = tok_ref.granted_access();
    if (flags & !token::FILTER_VALID_FLAGS) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut restricted_list: Vec<crate::lib::security::Sid> = Vec::new();
    if let Some(entries) = restricted_sids.capture_entries(1024)? {
        for entry in entries {
            let sid = entry
                .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
                .capture_sid()?;
            if restricted_list.try_reserve(1).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            restricted_list.push(sid);
        }
    }
    if (flags & token::FILTER_WRITE_RESTRICTED) != 0 && restricted_list.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut disable_list: Vec<crate::lib::security::Sid> = Vec::new();
    if let Some(entries) = sids_to_disable.capture_entries(1024)? {
        for entry in entries {
            let sid_sd = entry.nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID);
            if sid_sd.is_null() {
                continue;
            }
            let sid = sid_sd.capture_sid()?;
            if disable_list.try_reserve(1).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            disable_list.push(sid);
        }
    }
    let mut delete_privs: Vec<u64> = Vec::new();
    if let Some(entries) = privileges_to_delete.capture_entries(1024)? {
        for entry in entries {
            let luid = u64::from(entry.Luid.LowPart)
                | (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32);
            if delete_privs.try_reserve(1).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            delete_privs.push(luid);
        }
    }
    let new_body = tok_ref.filter(flags, &disable_list, &delete_privs, &restricted_list)?;
    let pending = zwtoken::reserve_created(rq, &new_body, granted, 0)?;
    pending.publish_to(new_token_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateToken`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_token<'s>(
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
) -> NtResult {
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
        Unsupported::absent(),
        Unsupported::absent(),
        Unsupported::absent(),
        UserIn::null(rq),
        owner,
        primary_group,
        default_dacl,
        source,
    )
}

/// `NtCreateTokenEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_token_ex<'s>(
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
    user_attributes: Unsupported,
    device_attributes: Unsupported,
    device_groups: Unsupported,
    mandatory_policy: UserIn<'s, u32>,
    owner: UserInBuf<'s>,
    primary_group: UserInBuf<'s>,
    default_dacl: UserInBuf<'s>,
    source: UserInBuf<'s>,
) -> NtResult {
    source.ignore("TOKEN_SOURCE metadata is not stored on NK tokens");
    user_attributes.reject_if_present()?;
    device_attributes.reject_if_present()?;
    device_groups.reject_if_present()?;
    let captured_mandatory_policy = match mandatory_policy.read_opt()? {
        Some(policy) if (policy & !3) == 0 => policy,
        Some(_) => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        None => crate::lib::security::token::TOKEN_MANDATORY_POLICY_NO_WRITE_UP,
    };
    if token_handle.is_null()
        || authentication_id.is_null()
        || expiration_time.is_null()
        || user.is_null()
        || groups.is_null()
        || privileges.is_null()
        || primary_group.is_null()
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    rq.require_privilege(crate::lib::security::token::SE_CREATE_TOKEN_PRIVILEGE)?;
    let ttype = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4)),
    };
    let oa = object_attributes.capture_oa()?;
    let l = authentication_id.read()?;
    let auth_luid = (u64::from(l.HighPart.cast_unsigned()) << 32) | u64::from(l.LowPart);
    let exp = expiration_time.read()?;

    let user_entry = user.capture::<SID_AND_ATTRIBUTES>()?;
    let user_attrs = user_entry.Attributes;
    let user_sid = user_entry
        .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
        .capture_sid()?;

    let mut cap_groups = Vec::new();
    for entry in groups
        .capture_entries(1024)?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?
    {
        let attrs = entry.Attributes;
        let sid = entry
            .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
            .capture_sid()?;
        cap_groups.push(crate::lib::security::token::SidAndAttributes {
            sid,
            attributes: attrs,
        });
    }

    let mut cap_privs = Vec::new();
    for entry in privileges
        .capture_entries(1024)?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?
    {
        let luid =
            (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32) | u64::from(entry.Luid.LowPart);
        cap_privs.push(crate::lib::security::token::Privilege {
            luid,
            attributes: entry.Attributes,
        });
    }

    let pg_cap = primary_group.capture::<TOKEN_PRIMARY_GROUP>()?;
    let pg_sid = pg_cap
        .nested_user_self_delimited(fields::TOKEN_PRIMARY_GROUP_SID)
        .capture_sid()?;

    let owner_sid = if owner.is_null() {
        user_sid.clone()
    } else {
        let op_cap = owner.capture::<TOKEN_OWNER>()?;
        let op = op_cap.nested_user_self_delimited(fields::TOKEN_OWNER_SID);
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
        let dp = dp_cap.nested_user_self_delimited(fields::TOKEN_DEFAULT_DACL_ACL);
        if dp.is_null() {
            None
        } else {
            Some(dp.capture_acl()?)
        }
    };

    let (pending, new_body) = zwtoken::create_token_core(
        rq,
        zwtoken::CreateTokenInputs {
            desired_access,
            oa,
            token_type: ttype,
            auth_luid,
            expiration_time: exp,
            user: crate::lib::security::token::SidAndAttributes {
                sid: user_sid,
                attributes: user_attrs,
            },
            groups: cap_groups,
            privileges: cap_privs,
            owner: owner_sid,
            primary_group: pg_sid,
            default_dacl: dacl,
            mandatory_policy: captured_mandatory_policy,
        },
    )?;
    pending.publish_to(token_handle)?;
    if crate::debug::trace_token() {
        let caller_pid = crate::process::process::current_pid();
        let kind = if ttype == TokenType::Primary {
            "primary"
        } else {
            "impersonation"
        };
        if let Some(sid) =
            crate::lib::security::sddl::sid_string(new_body.token().user.sid.as_slice())
        {
            kprintln!("se-token-create: pid={caller_pid} user={sid} type={kind}");
        }
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateLowBoxToken`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_low_box_token(
    rq: &Requestor<'_>,
    token_handle: UserOut<'_, Handle>,
    existing_token_handle: Handle,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    package_sid: UserSelfDelimited<'_>,
    capability_count: u32,
    capabilities: UserInBuf<'_>,
    _handle_count: u32,
    handles: UserIn<'_, Handle>,
) -> NtResult {
    const MAX_CAPABILITIES: u32 = 256;
    handles.ignore("NtCreateLowBoxToken handle list is not retained on NK tokens");
    if capability_count > MAX_CAPABILITIES {
        capabilities.ignore("capability_count exceeds maximum");
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if token_handle.is_null() {
        capabilities.ignore("null token_handle output");
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let captured_caps = if capability_count == 0 {
        capabilities.ignore("capability_count is zero");
        Vec::new()
    } else {
        if capabilities.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let entries =
            capabilities.capture_array::<SID_AND_ATTRIBUTES>(capability_count as usize)?;
        let mut out = crate::rt::try_vec_with_capacity(entries.len())?;
        for entry in entries {
            let sid = entry
                .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
                .capture_sid()?;
            if !zwtoken::is_capability_sid(&sid) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if entry.Attributes != crate::lib::security::token::SE_GROUP_ENABLED {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            out.push(crate::lib::security::token::SidAndAttributes {
                sid,
                attributes: crate::lib::security::token::SE_GROUP_ENABLED,
            });
        }
        out
    };
    let oa = object_attributes.capture_oa()?;
    let pkg = if package_sid.is_null() {
        None
    } else {
        Some(package_sid.capture_sid()?)
    };
    let pending = zwtoken::create_low_box_token_core(
        rq,
        existing_token_handle,
        desired_access,
        oa,
        pkg,
        captured_caps,
    )?;
    pending.publish_to(token_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAdjustGroupsToken`.
pub(crate) fn adjust_groups_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    reset_to_default: u8,
    new_state: UserCounted<'_, TokenGroupsSpec>,
    buffer_length: u32,
    mut previous_state: UserOutBuf<'_>,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    const MAX_GROUPS: usize = 1024;

    let base = zwtoken::lookup_token::<NoAccess>(token_handle, rq)?;
    let tok_ref = base.check::<TokenAdjustGroups>(rq)?;
    let tok_ref = if !previous_state.is_null() {
        tok_ref.check::<TokenQuery>(rq)?.into_inner()
    } else {
        tok_ref.into_inner()
    };

    let mut reqs: Vec<(crate::lib::security::Sid, u32)> = Vec::new();
    if reset_to_default == 0 {
        for entry in new_state
            .capture_entries(MAX_GROUPS)?
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?
        {
            let attrs = entry.Attributes;
            let sid = entry
                .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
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
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            token::AdjustGroupsOutcome::Error(st) => return Err(st),
        };

    return_length.write_opt(needed)?;
    if !previous_state.is_null() {
        if buffer_length < needed {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        let out = zwtoken::format_previous_groups(&prev, needed, previous_state.addr())?;
        previous_state.copy_from_slice(&out)?;
    }
    Ok(if all_assigned {
        NtSuccess::SUCCESS
    } else {
        NtSuccess::NOT_ALL_ASSIGNED
    })
}

// ---- Security descriptors on objects ------------------------------------

/// `NtQuerySecurityObject`.
pub(crate) fn query_security_object(
    rq: &Requestor<'_>,
    handle: Handle,
    security_information: u32,
    mut security_descriptor: UserOutBuf<'_>,
    length: u32,
    length_needed: UserOut<'_, u32>,
) -> NtResult {
    let filtered = super::query_security_object_bytes(rq, handle, security_information)?;
    let needed = u32::try_from(filtered.len())
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    length_needed.write_opt(needed)?;
    if length < needed {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    if !filtered.is_empty() {
        security_descriptor.copy_from_slice(&filtered)?;
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetSecurityObject`.
pub(crate) fn set_security_object(
    rq: &Requestor<'_>,
    handle: Handle,
    information: u32,
    descriptor: UserSelfDelimited<'_>,
) -> NtResult {
    let captured = descriptor.capture_sd()?;
    super::set_security_object_captured(rq, handle, information, captured)
}

// ---- Access checks & audit alarms ---------------------------------------

#[allow(clippy::too_many_arguments)]
fn access_check_adapter<'s>(
    tok: &crate::lib::security::token::Token,
    security_descriptor: UserSelfDelimited<'s>,
    desired_access: u32,
    generic_mapping: UserIn<'s, GENERIC_MAPPING>,
    privilege_set_out: Option<(UserOutBuf<'s>, UserOut<'s, u32>)>,
    granted_access: UserOut<'s, u32>,
    access_status: UserOut<'s, NTSTATUS>,
) -> NtResult {
    if security_descriptor.is_null()
        || generic_mapping.is_null()
        || granted_access.is_null()
        || access_status.is_null()
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mapping = generic_mapping.read()?;
    let (priv_buf_len, privilege_set_out) = if let Some((ps, psl)) = privilege_set_out {
        if psl.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let l = u32::try_from(ps.len_checked()?)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        if l < access::PRIVILEGE_SET_MIN_LEN_BYTES {
            psl.write(access::PRIVILEGE_SET_MIN_LEN_BYTES).ok();
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        (Some(l), Some((ps, psl)))
    } else {
        (None, None)
    };
    let captured_sd = security_descriptor.capture_sd()?;
    let eval = match access::evaluate_nt_access_check(
        tok,
        &captured_sd,
        desired_access,
        &mapping,
        priv_buf_len,
    ) {
        Ok(eval) => eval,
        Err((needed_opt, err)) => {
            if let (Some(needed), Some((_, psl))) = (needed_opt, privilege_set_out) {
                psl.write(needed).ok();
            }
            return Err(err);
        }
    };
    if let (Some((mut privilege_set, privilege_set_length)), Some(ps_bytes)) =
        (privilege_set_out, eval.priv_set_bytes)
    {
        if !privilege_set.is_null() {
            privilege_set.copy_from_slice(&ps_bytes)?;
        }
        privilege_set_length.write(eval.priv_set_len_needed)?;
    }
    granted_access.write(eval.granted)?;
    access_status.write(eval.status)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAccessCheck`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check<'s>(
    rq: &'s Requestor<'s>,
    security_descriptor: UserSelfDelimited<'s>,
    client_token: Handle,
    desired_access: u32,
    generic_mapping: UserIn<'s, GENERIC_MAPPING>,
    privilege_set: UserOutBuf<'s>,
    privilege_set_length: UserOut<'s, u32>,
    granted_access: UserOut<'s, u32>,
    access_status: UserOut<'s, NTSTATUS>,
) -> NtResult {
    let is_pseudo_token = matches!(client_token.as_usize() as isize, -6..=-4);
    let tok_ref = zwtoken::lookup_token::<TokenQuery>(client_token, rq)?;
    let tok = tok_ref.snapshot();
    if tok.token_type != TokenType::Impersonation && !is_pseudo_token {
        return Err(nk_ntabi::nt_err!(STATUS_NO_IMPERSONATION_TOKEN));
    }
    access_check_adapter(
        &tok,
        security_descriptor,
        desired_access,
        generic_mapping,
        Some((privilege_set, privilege_set_length)),
        granted_access,
        access_status,
    )
}

/// `NtAccessCheckByType`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check_by_type<'s>(
    rq: &'s Requestor<'s>,
    security_descriptor: UserSelfDelimited<'s>,
    principal_self_sid: UserSelfDelimited<'s>,
    client_token: Handle,
    desired_access: u32,
    object_type_list: Unsupported,
    object_type_list_length: u32,
    generic_mapping: UserIn<'s, GENERIC_MAPPING>,
    privilege_set: UserOutBuf<'s>,
    privilege_set_length: UserOut<'s, u32>,
    granted_access: UserOut<'s, u32>,
    access_status: UserOut<'s, NTSTATUS>,
) -> NtResult {
    principal_self_sid.ignore("PrincipalSelfSid substitution is not used without object-type ACEs");
    if object_type_list_length != 0 {
        object_type_list.reject_if_present()?;
    } else {
        object_type_list.ignore("object_type_list_length is zero");
    }
    nt_access_check(
        rq,
        security_descriptor,
        client_token,
        desired_access,
        generic_mapping,
        privilege_set,
        privilege_set_length,
        granted_access,
        access_status,
    )
}

/// `NtAccessCheckAndAuditAlarm`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check_and_audit_alarm<'s>(
    rq: &'s Requestor<'s>,
    subsystem_name: UserIn<'s, UNICODE_STRING>,
    handle_id: UserVa,
    object_type_name: UserIn<'s, UNICODE_STRING>,
    object_name: UserIn<'s, UNICODE_STRING>,
    security_descriptor: UserSelfDelimited<'s>,
    desired_access: u32,
    generic_mapping: UserIn<'s, GENERIC_MAPPING>,
    _object_creation: u8,
    granted_access: UserOut<'s, u32>,
    access_status: UserOut<'s, NTSTATUS>,
    generate_on_close: UserOut<'s, u8>,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; alarm strings are not recorded");
    handle_id.ignore("audit logging is disabled; handle ID is not recorded");
    object_type_name.ignore("audit logging is disabled; object type string is not recorded");
    object_name.ignore("audit logging is disabled; object name string is not recorded");
    audit::check_audit_privilege(rq)?;
    let tok = access::snapshot_impersonation_for_audit()?;
    let st = access_check_adapter(
        &tok,
        security_descriptor,
        desired_access,
        generic_mapping,
        None,
        granted_access,
        access_status,
    )?;
    if st == NtSuccess::SUCCESS {
        generate_on_close.write_opt(0u8)?;
    }
    Ok(st)
}

/// `NtAccessCheckByTypeAndAuditAlarm`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check_by_type_and_audit_alarm<'s>(
    rq: &'s Requestor<'s>,
    subsystem_name: UserIn<'s, UNICODE_STRING>,
    handle_id: UserVa,
    object_type_name: UserIn<'s, UNICODE_STRING>,
    object_name: UserIn<'s, UNICODE_STRING>,
    security_descriptor: UserSelfDelimited<'s>,
    principal_self_sid: UserSelfDelimited<'s>,
    desired_access: u32,
    _audit_type: u32,
    _flags: u32,
    object_type_list: Unsupported,
    object_type_list_length: u32,
    generic_mapping: UserIn<'s, GENERIC_MAPPING>,
    object_creation: u8,
    granted_access: UserOut<'s, u32>,
    access_status: UserOut<'s, NTSTATUS>,
    generate_on_close: UserOut<'s, u8>,
) -> NtResult {
    principal_self_sid.ignore("PrincipalSelfSid substitution is not used without object-type ACEs");
    if object_type_list_length != 0 {
        object_type_list.reject_if_present()?;
    } else {
        object_type_list.ignore("object_type_list_length is zero");
    }
    nt_access_check_and_audit_alarm(
        rq,
        subsystem_name,
        handle_id,
        object_type_name,
        object_name,
        security_descriptor,
        desired_access,
        generic_mapping,
        object_creation,
        granted_access,
        access_status,
        generate_on_close,
    )
}

/// `NtCloseObjectAuditAlarm`.
pub(crate) fn close_object_audit_alarm(
    rq: &Requestor<'_>,
    subsystem_name: Unsupported,
    handle_id: UserVa,
    _generate_on_close: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; close-object alarm is a no-op");
    handle_id.ignore("audit logging is disabled; close-object alarm is a no-op");
    audit::check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtDeleteObjectAuditAlarm`.
pub(crate) fn delete_object_audit_alarm(
    rq: &Requestor<'_>,
    subsystem_name: Unsupported,
    handle_id: UserVa,
    _generate_on_close: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; delete-object alarm is a no-op");
    handle_id.ignore("audit logging is disabled; delete-object alarm is a no-op");
    audit::check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtPrivilegeObjectAuditAlarm`.
pub(crate) fn privilege_object_audit_alarm(
    rq: &Requestor<'_>,
    subsystem_name: Unsupported,
    handle_id: UserVa,
    _client_token: Handle,
    _desired_access: u32,
    privileges: Unsupported,
    _access_granted: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; privilege-object alarm is a no-op");
    handle_id.ignore("audit logging is disabled; privilege-object alarm is a no-op");
    privileges.ignore("audit logging is disabled; privilege-object alarm is a no-op");
    audit::check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtPrivilegedServiceAuditAlarm`.
pub(crate) fn privileged_service_audit_alarm(
    rq: &Requestor<'_>,
    subsystem_name: Unsupported,
    service_name: Unsupported,
    _client_token: Handle,
    privileges: Unsupported,
    _access_granted: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; privileged-service alarm is a no-op");
    service_name.ignore("audit logging is disabled; privileged-service alarm is a no-op");
    privileges.ignore("audit logging is disabled; privileged-service alarm is a no-op");
    audit::check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}

// ---- Signing levels -----------------------------------------------------

/// `NtGetCachedSigningLevel`.
pub(crate) fn get_cached_signing_level(
    rq: &Requestor<'_>,
    file: Handle,
    flags: UserOut<'_, u32>,
    signing_level: UserOut<'_, u8>,
    thumbprint: UserOut<'_, u8>,
    thumbprint_size: UserOut<'_, u32>,
    thumbprint_algorithm: UserOut<'_, u32>,
) -> NtResult {
    flags.ignore("code-integrity signing level cache is unsupported");
    signing_level.ignore("code-integrity signing level cache is unsupported");
    thumbprint.ignore("code-integrity signing level cache is unsupported");
    thumbprint_size.ignore("code-integrity signing level cache is unsupported");
    thumbprint_algorithm.ignore("code-integrity signing level cache is unsupported");
    let _ = handle::lookup::<nk_ntabi::io::FILE_OBJECT, NoAccess>(file, rq)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}

/// `NtSetCachedSigningLevel`.
pub(crate) fn set_cached_signing_level(
    _rq: &Requestor<'_>,
    _flags: u32,
    _input_signing_level: u8,
    source_files: Unsupported,
    _source_file_count: u32,
    _target_file: Handle,
) -> NtResult {
    source_files.ignore("code-integrity signing level cache is unsupported");
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}

/// `NtCompareSigningLevels`.
pub(crate) fn compare_signing_levels(_rq: &Requestor<'_>, first: u8, second: u8) -> NtResult {
    if first >= second {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_HASH))
    }
}
