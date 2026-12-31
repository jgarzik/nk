//! Core token handle operations shared across `security` modules.
//!
//! Syscall adapters and all `User*` boundary types live in
//! [`super::syscalls`]; this module holds only owned-data helpers and
//! capability-typed token handle reservations.

#![deny(unsafe_code)]

use super::token;
use crate::lib::security::token::TokenType;
use crate::object::handle::{self, Granted, Right};
use crate::object::object::{self, ObRef};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use alloc::vec::Vec;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

use super::token::TokenDuplicate;

/// Capability-typed token lookup (token pseudo-handles `-4`/`-5`/`-6` are
/// resolved inside [`handle::lookup`]).
pub(super) fn lookup_token<R: Right<token::TokenBody>>(
    handle: Handle,
    rq: &Requestor<'_>,
) -> Result<Granted<token::TokenBody, R>, NtError> {
    handle::lookup::<token::TokenBody, R>(handle, rq)
}

/// Reserve a creation handle for a brand-new token object `token`, granting the
/// caller's requested access (generic-mapped) without re-checking against any
/// restrictive explicit SD just placed on the new token, matching Windows
/// `ObInsertObject` creation-handle semantics.
pub(super) fn reserve_created(
    rq: &Requestor<'_>,
    token: &ObRef<token::TokenBody>,
    access: u32,
    attributes: u32,
) -> Result<handle::PendingHandle, NtError> {
    let granted = object::TOKEN_TYPE.resolve_access(access);
    let kernel_handle = handle::is_kernel_handle_open(rq, attributes);
    handle::PendingHandle::reserve_typed(
        token,
        granted,
        crate::lib::object::handles::Attributes::requested(attributes),
        kernel_handle,
    )
}

/// Reserve a handle to an existing `token`, enforcing `SeAccessCheck` for
/// `UserMode` callers via `ObOpenObjectByPointer`.
pub(super) fn reserve_open(
    rq: &Requestor<'_>,
    token: &ObRef<token::TokenBody>,
    access: u32,
    attributes: u32,
) -> Result<handle::PendingHandle, NtError> {
    handle::PendingHandle::reserve_by_ref(token, attributes, access, rq)
}

/// Core of `NtOpenProcessToken` / `NtOpenProcessTokenEx`: reserve a handle to
/// the process's primary token and return `(pending, target_pid, granted)`.
pub(super) fn open_process_token_core(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
) -> Result<(handle::PendingHandle, u64, u32), NtError> {
    let process = handle::lookup_any::<
        crate::process::process::Process,
        crate::process::process::ProcessQueryAny,
    >(process_handle, rq)?;
    let primary = crate::process::process::primary_token_of(&process)
        .ok_or(nk_ntabi::nt_err!(STATUS_NO_TOKEN))?;
    let pending = reserve_open(rq, &primary, desired_access, handle_attributes)?;
    let granted = pending.granted_access();
    Ok((pending, process.pid(), granted))
}

/// Core of `NtDuplicateToken` on already-captured object attributes.
pub(super) fn duplicate_token_core(
    rq: &Requestor<'_>,
    existing_handle: Handle,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    effective_only: bool,
    new_type: TokenType,
) -> Result<handle::PendingHandle, NtError> {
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
        .map_err(|_| nk_ntabi::nt_err!(STATUS_BAD_IMPERSONATION_LEVEL))?;
    let held = source
        .duplicate(new_type, level, effective_only)
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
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
    reserve_created(rq, &held, access, attributes)
}

/// Inputs captured from the caller for `NtCreateToken` / `NtCreateTokenEx`.
pub(super) struct CreateTokenInputs {
    pub(super) desired_access: u32,
    pub(super) oa: Option<CapturedObjectAttributes>,
    pub(super) token_type: TokenType,
    pub(super) auth_luid: u64,
    pub(super) expiration_time: i64,
    pub(super) user: crate::lib::security::token::SidAndAttributes,
    pub(super) groups: Vec<crate::lib::security::token::SidAndAttributes>,
    pub(super) privileges: Vec<crate::lib::security::token::Privilege>,
    pub(super) owner: crate::lib::security::Sid,
    pub(super) primary_group: crate::lib::security::Sid,
    pub(super) default_dacl: Option<crate::lib::security::Acl>,
    pub(super) mandatory_policy: u32,
}

/// Core of `NtCreateToken` / `NtCreateTokenEx` on already-captured inputs.
pub(super) fn create_token_core(
    rq: &Requestor<'_>,
    inputs: CreateTokenInputs,
) -> Result<(handle::PendingHandle, ObRef<token::TokenBody>), NtError> {
    let oa_attrs = inputs.oa.as_ref().map_or(0, |a| a.attributes());
    let imp_level = inputs
        .oa
        .as_ref()
        .and_then(|a| a.qos())
        .map_or(crate::lib::security::token::SECURITY_IMPERSONATION, |q| {
            q.ImpersonationLevel
        });
    let captured_sd = match inputs.oa.as_ref() {
        Some(a) => a.security_descriptor()?,
        None => None,
    };
    let tok_id = token::allocate_luid();
    let mod_id = token::allocate_luid();
    let new_tok = crate::lib::security::token::Token {
        user: inputs.user,
        groups: inputs.groups,
        restricted_sids: Vec::new(),
        restricted: false,
        write_restricted: false,
        origin: 0,
        mandatory_policy: inputs.mandatory_policy,
        ui_access: 0,
        virtualization_allowed: 0,
        virtualization_enabled: 0,
        is_appcontainer: false,
        appcontainer_number: 0,
        package_sid: None,
        capabilities: Vec::new(),
        privileges: inputs.privileges,
        owner: inputs.owner,
        primary_group: inputs.primary_group,
        default_dacl: inputs.default_dacl,
        token_type: inputs.token_type,
        impersonation_level: imp_level,
        token_id: tok_id,
        authentication_id: inputs.auth_luid,
        modified_id: mod_id,
        expiration_time: inputs.expiration_time,
        session_id: 0,
        dynamic_charged: crate::lib::security::token::DYNAMIC_CHARGE,
        dynamic_available: 0,
    };
    let explicit_parts = captured_sd.map(crate::security::Copies::parts);
    let mapping = super::access::mapping_of_ref(&object::TOKEN_TYPE.generic_mapping_copy());
    let sd = if explicit_parts.is_some() {
        match crate::lib::security::assign::assign_security(
            &crate::lib::security::assign::Creation {
                parent: None,
                explicit: explicit_parts.as_ref(),
                token: &new_tok,
                is_directory: false,
                mapping,
                kernel_mode: true,
            },
        ) {
            Ok(bytes) => Some(bytes),
            Err(crate::lib::security::assign::AssignError::InvalidOwner) => {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_OWNER));
            }
            Err(crate::lib::security::assign::AssignError::PrivilegeNotHeld) => {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            Err(crate::lib::security::assign::AssignError::InvalidAcl) => {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_ACL));
            }
        }
    } else {
        None
    };
    let new_body =
        token::create(new_tok).ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&new_body, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let grant = if inputs.desired_access == 0 {
        0x000F_01FF // TOKEN_ALL_ACCESS
    } else {
        inputs.desired_access
    };
    let pending = reserve_created(rq, &new_body, grant, oa_attrs)?;
    Ok((pending, new_body))
}

/// Validate that `sid` is a Windows AppContainer capability SID (`S-1-15-3-*`).
pub(super) fn is_capability_sid(sid: &crate::lib::security::Sid) -> bool {
    let b = sid.as_slice();
    b.len() >= 16
        && b[0] == 1
        && b[1] >= 2
        && b[2..8] == [0, 0, 0, 0, 0, 15]
        && u32::from_le_bytes([b[8], b[9], b[10], b[11]]) == 3
}

/// Core of `NtCreateLowBoxToken` on already-captured inputs.
pub(super) fn create_low_box_token_core(
    rq: &Requestor<'_>,
    existing_token_handle: Handle,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    package_sid: Option<crate::lib::security::Sid>,
    captured_caps: Vec<crate::lib::security::token::SidAndAttributes>,
) -> Result<handle::PendingHandle, NtError> {
    let tok_ref = lookup_token::<TokenDuplicate>(existing_token_handle, rq)?;
    let granted = tok_ref.granted_access();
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
    if let Some(pkg) = package_sid {
        match crate::lib::security::sid::app_container_sid_type(&pkg) {
            crate::lib::security::sid::AppContainerSidType::Parent
            | crate::lib::security::sid::AppContainerSidType::Child => {}
            _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        }
        if copy.is_appcontainer {
            let is_direct_child = copy.package_sid.as_ref().is_some_and(|cur_pkg| {
                crate::lib::security::sid::app_container_parent(pkg.as_slice())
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
        if copy.effective_integrity_level()
            > crate::lib::security::token::SECURITY_MANDATORY_LOW_RID
        {
            copy.set_integrity_level(crate::lib::security::token::SECURITY_MANDATORY_LOW_RID);
        }
        for g in &mut copy.groups {
            if g.sid.as_slice() == crate::lib::security::token::ADMINISTRATORS
                || g.sid.as_slice() == crate::lib::security::token::LOCAL_SYSTEM
                || (g.attributes & crate::lib::security::token::SE_GROUP_OWNER) != 0
            {
                g.attributes &= !(crate::lib::security::token::SE_GROUP_ENABLED
                    | crate::lib::security::token::SE_GROUP_OWNER);
                g.attributes |= crate::lib::security::token::SE_GROUP_USE_FOR_DENY_ONLY;
            }
        }
        copy.privileges
            .retain(|p| matches!(p.luid, 19 | 23 | 25 | 33 | 34));
    } else if !captured_caps.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let new_body = token::create(copy).ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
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
    reserve_created(rq, &new_body, grant, oa_attrs)
}

/// Format a `TOKEN_GROUPS` previous-state buffer for `NtAdjustGroupsToken`.
pub(super) fn format_previous_groups(
    prev: &[(Vec<u8>, u32)],
    needed: u32,
    base_addr: usize,
) -> Result<Vec<u8>, NtError> {
    let header_bytes = 8 + prev.len() * 16;
    let mut out = alloc::vec![0u8; needed as usize];
    let prev_count =
        u32::try_from(prev.len()).map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
    out[0..4].copy_from_slice(&prev_count.to_le_bytes());
    let mut sid_off = header_bytes;
    for (i, (sid, attrs)) in prev.iter().enumerate() {
        let entry_off = 8 + i * 16;
        let sid_addr = base_addr.wrapping_add(sid_off);
        out[entry_off..entry_off + 8].copy_from_slice(&(sid_addr as u64).to_le_bytes());
        out[entry_off + 8..entry_off + 12].copy_from_slice(&attrs.to_le_bytes());
        out[sid_off..sid_off + sid.len()].copy_from_slice(sid);
        sid_off += (sid.len() + 3) & !3;
    }
    Ok(out)
}
