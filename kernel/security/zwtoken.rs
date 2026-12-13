//! Tokens by handle: NT system services for opening, duplicating, querying,
//! modifying, filtering, comparing, and creating access tokens.
//!
//! Every raw caller pointer is wrapped into a `Caller*` handle at the
//! `svc::nt` boundary thunk (`register_services!`), so this entire module is
//! enforced 100% safe Rust via `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]

use super::token;
use crate::object::handle::{self, Granted, NoAccess, Right};
use crate::object::object::{self, ObRef};
use crate::syscall::capture::{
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
use nk_security::information::{class_known, token_information_buffer};
use nk_security::token::TokenType;

use super::token::{
    TokenAdjustDefault, TokenAdjustGroups, TokenAdjustPrivileges, TokenAdjustSessionId,
    TokenDuplicate, TokenQuery, TokenQuerySource,
};

/// Capability-typed token lookup (token pseudo-handles `-4`/`-5`/`-6` are
/// resolved inside [`handle::lookup`]).
pub(super) fn lookup_token<R: Right<token::TokenBody>>(
    handle: Handle,
    rq: &Requestor<'_>,
) -> Result<Granted<token::TokenBody, R>, NTSTATUS> {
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
) -> NtResult {
    let granted = object::TOKEN_TYPE.resolve_access(access);
    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
    let pending = handle::PendingHandle::reserve_typed(
        token,
        granted,
        nk_object::handles::Attributes {
            inherit: (attributes & nk_ntabi::ob::OBJ_INHERIT) != 0,
            protect_from_close: (attributes & nk_ntabi::ob::OBJ_PROTECT_CLOSE) != 0,
        },
        kernel_handle,
    )?;
    pending.publish_to(opened)?;
    Ok(NtSuccess::SUCCESS)
}

/// A handle to `token` with `access` and the attributes given, written
/// to `opened`. Enforces `SeAccessCheck` for `UserMode` callers via
/// `ObOpenObjectByPointer`, returning the granted access mask once published.
pub(super) fn open_granted(
    rq: &Requestor<'_>,
    token: &ObRef<token::TokenBody>,
    access: u32,
    attributes: u32,
    opened: UserOut<'_, Handle>,
) -> Result<u32, NTSTATUS> {
    let pending = handle::PendingHandle::reserve_by_ref(token, attributes, access, rq)?;
    let granted = pending.granted_access();
    pending.publish_to(opened)?;
    Ok(granted)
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
) -> NtResult {
    let _ = open_granted(rq, token, access, attributes, opened)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`ZwOpenProcessTokenEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenprocesstokenex):
/// a handle to the primary token of the process a handle names.
pub(crate) fn open_process_token_ex(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
    token_handle: UserOut<'_, Handle>,
) -> NtResult {
    let process = handle::lookup_any::<
        crate::process::process::Process,
        crate::process::process::ProcessQueryAny,
    >(process_handle, rq)?;
    let primary = crate::process::process::primary_token_of(&process).ok_or(STATUS_NO_TOKEN)?;
    let granted = open_granted(
        rq,
        &primary,
        desired_access,
        handle_attributes,
        token_handle,
    )?;
    if crate::debug::trace_token() {
        let caller_pid = crate::process::process::current_pid();
        let target_pid = process.pid();
        let mode = if rq.is_user() { "user" } else { "kernel" };
        kprintln!(
            "se-token-open: pid={caller_pid} target={target_pid} mode={mode} desired={desired_access:#x} granted={granted:#x}"
        );
    }
    Ok(NtSuccess::SUCCESS)
}

/// [`ZwDuplicateToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicatetoken):
/// a new token that is a copy of the one a handle names, of the type
/// asked, and a handle to it.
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
    let (attributes, requested) = match oa.as_ref() {
        Some(oa) => (oa.attributes(), oa.qos().map(|q| q.ImpersonationLevel)),
        None => (0, None),
    };
    let sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TOKEN_TYPE.generic_mapping_copy(),
        rq,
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
        && !crate::object::security::set_typed(&held, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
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
/// buffer (`nk_security::information::token_information_buffer`).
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
        lookup_token::<TokenQuerySource>(token_handle, rq)?.into_inner()
    } else {
        lookup_token::<TokenQuery>(token_handle, rq)?.into_inner()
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
        Err(nk_security::information::QueryError::NotFound) => {
            Err(nk_ntabi::nt_err!(STATUS_NOT_FOUND))
        }
        Err(nk_security::information::QueryError::InvalidInfoClass) => {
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

/// `NtQuerySecurityAttributesToken`: NK does not attach security attributes
/// to tokens.
pub(crate) fn query_security_attributes_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    attributes: UserInBuf<'_>,
    number_of_attributes: u32,
    mut buffer: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let _ = lookup_token::<TokenQuery>(token_handle, rq)?;
    if attributes.is_null() && number_of_attributes == 0 {
        const EMPTY_LEN: u32 = 16;
        return_length.write_opt(EMPTY_LEN)?;
        if length < EMPTY_LEN {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        let mut out = [0u8; EMPTY_LEN as usize];
        out[0..2].copy_from_slice(&1u16.to_le_bytes()); // Version = 1
        buffer.copy_from_slice(&out)?;
        return Ok(NtSuccess::SUCCESS);
    }
    return_length.write_opt(0u32)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_FOUND))
}

/// `NtOpenProcessToken`: open the primary token of `process_handle`.
pub(crate) fn open_process_token(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    token_handle: UserOut<'_, Handle>,
) -> NtResult {
    open_process_token_ex(rq, process_handle, desired_access, 0, token_handle)
}

/// `NtOpenThreadToken`: open the impersonation token of `thread_handle`.
pub(crate) fn open_thread_token(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    desired_access: u32,
    open_as_self: u8,
    token_handle: UserOut<'_, Handle>,
) -> NtResult {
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
            previous_state.write_at(4 + i * size_of::<LUID_AND_ATTRIBUTES>(), la)?;
        }
    }
    Ok(if all_assigned {
        NtSuccess::SUCCESS
    } else {
        NtSuccess::NOT_ALL_ASSIGNED
    })
}

/// `NtSetInformationToken`: update mutable token fields.
pub(crate) fn set_information_token(
    rq: &Requestor<'_>,
    token_handle: Handle,
    token_information_class: u32,
    token_information: UserInBuf<'_>,
    token_information_length: u32,
) -> NtResult {
    use nk_security::information::{SetDecodeError, TokenSet, TokenSetClass};

    let map_decode_err = |e: SetDecodeError| match e {
        SetDecodeError::InfoLengthMismatch => STATUS_INFO_LENGTH_MISMATCH,
        SetDecodeError::InvalidParameter => STATUS_INVALID_PARAMETER,
        SetDecodeError::InvalidSid => STATUS_INVALID_SID,
    };

    let base = lookup_token::<NoAccess>(token_handle, rq)?;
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
            token_information.copy_to_slice(&mut inline[..need])?;
            TokenSet::decode_inline(class, &inline[..need]).map_err(map_decode_err)?
        }
        TokenSetClass::AuditPolicy => {
            if len == 0 {
                TokenSet::AuditPolicy(None)
            } else if len > nk_security::information::MAX_AUDIT_POLICY_BYTES {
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
                let linked = lookup_token::<TokenQuery>(linked_h, rq)?.into_inner();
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
            nk_security::token::SE_RELABEL_PRIVILEGE,
            nk_security::token::SE_TCB_PRIVILEGE,
        ]);
    let allow_arbitrary_owner = matches!(op, TokenSet::Owner(_))
        && rq.has_any_privilege(&[
            nk_security::token::SE_RESTORE_PRIVILEGE,
            nk_security::token::SE_TCB_PRIVILEGE,
        ]);
    source.apply_set(op, allow_raise_integrity, allow_arbitrary_owner)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCompareTokens`: compare two tokens for security equivalence.
pub(crate) fn compare_tokens(
    rq: &Requestor<'_>,
    first_token_handle: Handle,
    second_token_handle: Handle,
    equal: UserOut<'_, u8>,
) -> NtResult {
    if equal.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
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
    Ok(NtSuccess::SUCCESS)
}

/// `NtPrivilegeCheck`: check whether `client_token` holds the privileges
/// requested in `required_privileges` and write `1`/`0` to `result`.
pub(crate) fn privilege_check(
    rq: &Requestor<'_>,
    client_token: Handle,
    required_privileges: UserCountedInOut<'_, PrivilegeSetSpec>,
    result: UserOut<'_, u8>,
) -> NtResult {
    if result.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let tok_ref = lookup_token::<TokenQuery>(client_token, rq)?;
    let Some((hdr, entries, mut out_entries)) =
        required_privileges.capture_entries_for_write(64)?
    else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let count = entries.len();
    let any_mode = (hdr.control & 1) == 0; // PRIVILEGE_SET_ALL_NECESSARY = 1
    let mut matched = 0usize;
    for (i, mut entry) in entries.into_iter().enumerate() {
        let luid =
            (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32) | u64::from(entry.Luid.LowPart);
        if tok_ref.privilege_enabled(luid) {
            matched += 1;
            entry.Attributes |= 0x8000_0000; // SE_PRIVILEGE_USED_FOR_ACCESS
            out_entries
                .write_at(i * size_of::<LUID_AND_ATTRIBUTES>(), entry)
                .ok();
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

/// `NtFilterToken`: create a filtered duplicate of `existing_token_handle`.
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
    let tok_ref = lookup_token::<TokenDuplicate>(existing_token_handle, rq)?;
    let granted = tok_ref.granted_access();
    let new_body = token::filter_token_core(
        &tok_ref,
        flags,
        sids_to_disable,
        privileges_to_delete,
        restricted_sids,
    )?;
    open_created(rq, &new_body, granted, 0, new_token_handle)
}

/// `NtCreateToken`: create a new primary or impersonation access token.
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
        capture::Unsupported::absent(),
        capture::Unsupported::absent(),
        capture::Unsupported::absent(),
        UserIn::null(rq),
        owner,
        primary_group,
        default_dacl,
        source,
    )
}

/// `NtCreateTokenEx`: extended token creation (`lsasrv.dll`).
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
    user_attributes: capture::Unsupported,
    device_attributes: capture::Unsupported,
    device_groups: capture::Unsupported,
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
        None => nk_security::token::TOKEN_MANDATORY_POLICY_NO_WRITE_UP,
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
    rq.require_privilege(nk_security::token::SE_CREATE_TOKEN_PRIVILEGE)?;
    let ttype = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4)),
    };
    let oa = object_attributes.capture_oa()?;
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let imp_level = oa
        .as_ref()
        .and_then(|a| a.qos())
        .map_or(nk_security::token::SECURITY_IMPERSONATION, |q| {
            q.ImpersonationLevel
        });
    let captured_sd = match oa.as_ref() {
        Some(a) => a.security_descriptor()?,
        None => None,
    };
    let l = authentication_id.read()?;
    let auth_luid = (u64::from(l.HighPart.cast_unsigned()) << 32) | u64::from(l.LowPart);
    let exp = expiration_time.read()?;

    let user_entry = user.capture::<SID_AND_ATTRIBUTES>()?;
    let user_attrs = user_entry.Attributes;
    let user_sid = user_entry
        .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
        .capture_sid()?;

    let mut cap_groups = alloc::vec::Vec::new();
    for entry in groups
        .capture_entries(1024)?
        .ok_or(STATUS_INVALID_PARAMETER)?
    {
        let attrs = entry.Attributes;
        let sid = entry
            .nested_user_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
            .capture_sid()?;
        cap_groups.push(nk_security::token::SidAndAttributes {
            sid,
            attributes: attrs,
        });
    }

    let mut cap_privs = alloc::vec::Vec::new();
    for entry in privileges
        .capture_entries(1024)?
        .ok_or(STATUS_INVALID_PARAMETER)?
    {
        let luid =
            (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32) | u64::from(entry.Luid.LowPart);
        cap_privs.push(nk_security::token::Privilege {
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

    let tok_id = token::allocate_luid();
    let mod_id = token::allocate_luid();
    let new_tok = nk_security::token::Token {
        user: nk_security::token::SidAndAttributes {
            sid: user_sid,
            attributes: user_attrs,
        },
        groups: cap_groups,
        restricted_sids: alloc::vec::Vec::new(),
        restricted: false,
        write_restricted: false,
        origin: 0,
        mandatory_policy: captured_mandatory_policy,
        ui_access: 0,
        virtualization_allowed: 0,
        virtualization_enabled: 0,
        is_appcontainer: false,
        appcontainer_number: 0,
        package_sid: None,
        capabilities: alloc::vec::Vec::new(),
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
        dynamic_charged: nk_security::token::DYNAMIC_CHARGE,
        dynamic_available: 0,
    };
    let explicit_parts = captured_sd.map(crate::security::Copies::parts);
    let mapping = super::access::mapping_of_ref(&object::TOKEN_TYPE.generic_mapping_copy());
    let sd = if explicit_parts.is_some() {
        match nk_security::assign::assign_security(&nk_security::assign::Creation {
            parent: None,
            explicit: explicit_parts.as_ref(),
            token: &new_tok,
            is_directory: false,
            mapping,
            kernel_mode: true,
        }) {
            Ok(bytes) => Some(bytes),
            Err(nk_security::assign::AssignError::InvalidOwner) => {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_OWNER));
            }
            Err(nk_security::assign::AssignError::PrivilegeNotHeld) => {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            Err(nk_security::assign::AssignError::InvalidAcl) => {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_ACL));
            }
        }
    } else {
        None
    };
    let new_body = token::create(new_tok).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&new_body, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let grant = if desired_access == 0 {
        0x000F_01FF // TOKEN_ALL_ACCESS
    } else {
        desired_access
    };
    let res = open_created(rq, &new_body, grant, oa_attrs, token_handle);
    if res.is_ok() && crate::debug::trace_token() {
        let caller_pid = crate::process::process::current_pid();
        let kind = if ttype == nk_security::token::TokenType::Primary {
            "primary"
        } else {
            "impersonation"
        };
        if let Some(sid) = nk_security::sddl::sid_string(new_body.token().user.sid.as_slice()) {
            kprintln!("se-token-create: pid={caller_pid} user={sid} type={kind}");
        }
    }
    res
}

/// Validate that `sid` is a Windows AppContainer capability SID (`S-1-15-3-*`).
fn is_capability_sid(sid: &nk_security::Sid) -> bool {
    let b = sid.as_slice();
    b.len() >= 16
        && b[0] == 1
        && b[1] >= 2
        && b[2..8] == [0, 0, 0, 0, 0, 15]
        && u32::from_le_bytes([b[8], b[9], b[10], b[11]]) == 3
}

/// `NtCreateLowBoxToken`: create a LowBox / AppContainer duplicate of
/// `existing_token_handle`.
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
        alloc::vec::Vec::new()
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
            if !is_capability_sid(&sid) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if entry.Attributes != nk_security::token::SE_GROUP_ENABLED {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            out.push(nk_security::token::SidAndAttributes {
                sid,
                attributes: nk_security::token::SE_GROUP_ENABLED,
            });
        }
        out
    };
    let tok_ref = lookup_token::<TokenDuplicate>(existing_token_handle, rq)?;
    let granted = tok_ref.granted_access();
    let oa = object_attributes.capture_oa()?;
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TOKEN_TYPE.generic_mapping_copy(),
        rq,
    )?;
    let mut copy = tok_ref.snapshot();
    let parent_id = copy.token_id;
    let orig = tok_ref.origin();
    copy.token_id = token::allocate_luid();
    copy.modified_id = token::allocate_luid();
    if !package_sid.is_null() {
        let pkg = package_sid.capture_sid()?;
        match nk_security::sid::app_container_sid_type(&pkg) {
            nk_security::sid::AppContainerSidType::Parent
            | nk_security::sid::AppContainerSidType::Child => {}
            _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        }
        if copy.is_appcontainer {
            // An existing AppContainer token may only derive a child
            // AppContainer of its own package SID with a subset of its
            // already-enabled capabilities (preventing package pivot or
            // capability minting).
            let is_direct_child = copy.package_sid.as_ref().is_some_and(|cur_pkg| {
                nk_security::sid::app_container_parent(pkg.as_slice())
                    .is_some_and(|(parent, len)| &parent[..len] == cur_pkg.as_slice())
            });
            let caps_subset = captured_caps
                .iter()
                .all(|cap| copy.has_capability(cap.sid.as_slice()));
            if !is_direct_child || !caps_subset {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
        }
        copy.is_appcontainer = true;
        copy.appcontainer_number = token::allocate_appcontainer_number();
        copy.package_sid = Some(pkg);
        copy.capabilities = captured_caps;
        if copy.effective_integrity_level() > nk_security::token::SECURITY_MANDATORY_LOW_RID {
            copy.set_integrity_level(nk_security::token::SECURITY_MANDATORY_LOW_RID);
        }
        for g in &mut copy.groups {
            if g.sid.as_slice() == nk_security::token::ADMINISTRATORS
                || g.sid.as_slice() == nk_security::token::LOCAL_SYSTEM
                || (g.attributes & nk_security::token::SE_GROUP_OWNER) != 0
            {
                g.attributes &=
                    !(nk_security::token::SE_GROUP_ENABLED | nk_security::token::SE_GROUP_OWNER);
                g.attributes |= nk_security::token::SE_GROUP_USE_FOR_DENY_ONLY;
            }
        }
        copy.privileges
            .retain(|p| matches!(p.luid, 19 | 23 | 25 | 33 | 34));
    } else if !captured_caps.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let new_body = token::create(copy).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&new_body, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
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

    let base = lookup_token::<NoAccess>(token_handle, rq)?;
    let tok_ref = base.check::<TokenAdjustGroups>(rq)?;
    let tok_ref = if !previous_state.is_null() {
        tok_ref.check::<TokenQuery>(rq)?.into_inner()
    } else {
        tok_ref.into_inner()
    };

    let mut reqs: alloc::vec::Vec<(nk_security::Sid, u32)> = alloc::vec::Vec::new();
    if reset_to_default == 0 {
        for entry in new_state
            .capture_entries(MAX_GROUPS)?
            .ok_or(STATUS_INVALID_PARAMETER)?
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
            token::AdjustGroupsOutcome::Error(st) => return Err(st.into()),
        };

    let header_bytes = 8 + prev.len() * 16;
    return_length.write_opt(needed)?;
    if !previous_state.is_null() {
        if buffer_length < needed {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        let mut out = alloc::vec![0u8; needed as usize];
        let prev_count =
            u32::try_from(prev.len()).map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
        out[0..4].copy_from_slice(&prev_count.to_le_bytes());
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
        NtSuccess::SUCCESS
    } else {
        NtSuccess::NOT_ALL_ASSIGNED
    })
}

/// `NtGetCachedSigningLevel`: NK does not maintain a code-integrity signing
/// level EA cache; validate the file handle and report `STATUS_NOT_SUPPORTED`.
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
    let _ = handle::lookup::<nk_ntabi::io::FILE_OBJECT, handle::NoAccess>(file, rq)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}

/// `NtSetCachedSigningLevel`: NK does not maintain a code-integrity signing
/// level cache; report `STATUS_NOT_SUPPORTED` per contract.
pub(crate) fn set_cached_signing_level(
    _rq: &Requestor<'_>,
    _flags: u32,
    _input_signing_level: u8,
    source_files: capture::Unsupported,
    _source_file_count: u32,
    _target_file: Handle,
) -> NtResult {
    source_files.ignore("code-integrity signing level cache is unsupported");
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}

/// `NtCompareSigningLevels`: compare two signing levels (`STATUS_SUCCESS` when
/// `first >= second`, else `STATUS_INVALID_IMAGE_HASH`).
pub(crate) fn compare_signing_levels(_rq: &Requestor<'_>, first: u8, second: u8) -> NtResult {
    if first >= second {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_HASH))
    }
}
