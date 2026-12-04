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
    self, CallerIn, CallerInBuf, CallerInOutBuf, CallerOut, CallerOutBuf, CallerSelfDelimited,
    Requestor, fields,
};
use core::mem::{offset_of, size_of};
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::se::{
    LUID, LUID_AND_ATTRIBUTES, PRIVILEGE_SET, SID_AND_ATTRIBUTES, TOKEN_DEFAULT_DACL, TOKEN_GROUPS,
    TOKEN_OWNER, TOKEN_PRIMARY_GROUP, TOKEN_PRIVILEGES,
};
use nk_ntabi::status::*;
use nk_se::information::{class_known, token_information_buffer};
use nk_se::token::TokenType;

crate::define_right!(token::TokenBody =>
    struct TokenDuplicate = 0x0002;
    struct TokenQuery = 0x0008;
    struct TokenAdjustDefault = 0x0080;
    struct TokenAdjustSessionId = 0x0100;
);

/// Capability-typed token lookup supporting Windows 10 token pseudo-handles
/// (`-4` = current process token, `-5` = current thread token, `-6` = effective
/// token) (`OB-15`, `SVC-7`).
fn lookup_token<R: Right<token::TokenBody>>(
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

/// The token object a handle names, with what the handle was granted.
/// Also resolves Windows 10 token pseudo-handles (`-4` = current process
/// token, `-5` = current thread token, `-6` = effective token).
pub(super) fn referenced_token(
    handle: Handle,
    desired: u32,
) -> Result<(ObRef<token::TokenBody>, u32), NTSTATUS> {
    let mode = crate::svc::capture::mode();
    // Windows 10 token pseudo-handles (`-4`/`-5`/`-6`) grant ONLY
    // `TOKEN_QUERY | TOKEN_QUERY_SOURCE` (`0x0018`), never adjust/duplicate
    // rights (SEC-4).
    const PSEUDO_GRANTED: u32 = 0x0018;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let raw = handle.as_usize() as isize;
    if matches!(raw, -6..=-4) {
        if crate::svc::capture::is_user(mode) {
            let mapped = object::TOKEN_TYPE.resolve_access(desired & !MAXIMUM_ALLOWED);
            if (mapped & !PSEUDO_GRANTED) != 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
        }
        match raw {
            -4 => {
                let tok = crate::ps::process::CurrentProcess::get()
                    .and_then(|p| p.primary_token())
                    .ok_or(STATUS_NO_TOKEN)?;
                return Ok((tok, PSEUDO_GRANTED));
            }
            -5 => {
                let (tok, _) = crate::ke::thread::CurrentThread::get()
                    .and_then(|t| t.impersonation_token())
                    .ok_or(STATUS_NO_TOKEN)?;
                return Ok((tok, PSEUDO_GRANTED));
            }
            -6 => {
                let (tok, _) = crate::ke::thread::CurrentThread::get()
                    .and_then(|t| t.effective_token())
                    .ok_or(STATUS_NO_TOKEN)?;
                return Ok((tok, PSEUDO_GRANTED));
            }
            _ => unreachable!(),
        }
    }
    let hmode = crate::svc::capture::handle_mode(mode);
    handle::reference_typed::<token::TokenBody>(handle, desired, hmode)
        .map(|(body, information)| (body, information.granted))
}

/// Open a creation handle for a brand-new token object `token`, granting the
/// caller's requested access (generic-mapped) without re-checking against any
/// restrictive explicit SD just placed on the new token, matching Windows
/// `ObInsertObject` creation-handle semantics.
pub(super) fn open_created(
    token: &ObRef<token::TokenBody>,
    access: u32,
    attributes: u32,
    opened: CallerOut<Handle>,
) -> NTSTATUS {
    let mode = opened.mode();
    let granted = object::TOKEN_TYPE.resolve_access(access);
    let kernel_handle = handle::is_kernel_handle_open(mode, attributes);
    let h = match handle::open_typed(
        token,
        granted,
        nk_ob::handles::Attributes {
            inherit: (attributes & nk_ntabi::ob::OBJ_INHERIT) != 0,
            protect_from_close: (attributes & nk_ntabi::ob::OBJ_PROTECT_CLOSE) != 0,
        },
        kernel_handle,
    ) {
        Ok(h) => h,
        Err(status) => return status,
    };
    if let Err(err) = opened.write(h) {
        let _ = handle::close_for(h.as_u64(), crate::svc::capture::handle_mode(mode));
        return err;
    }
    STATUS_SUCCESS
}

/// A handle to `token` with `access` and the attributes given, written
/// to `opened`. Enforces `SeAccessCheck` for `UserMode` callers via
/// `ObOpenObjectByPointer`.
pub(super) fn open(
    token: &ObRef<token::TokenBody>,
    access: u32,
    attributes: u32,
    opened: CallerOut<Handle>,
) -> NTSTATUS {
    let mode = opened.mode();
    let h = match handle::open_object_by_ref(token, attributes, access, mode) {
        Ok(h) => h,
        Err(status) => return status,
    };
    if let Err(err) = opened.write(h) {
        let _ = handle::close_for(h.as_u64(), crate::svc::capture::handle_mode(mode));
        return err;
    }
    STATUS_SUCCESS
}

/// [`ZwOpenProcessTokenEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenprocesstokenex):
/// a handle to the primary token of the process a handle names.
pub fn open_process_token_ex(
    process_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
    token_handle: CallerOut<Handle>,
) -> NTSTATUS {
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let mode = token_handle.mode();
    let (process, info) = match handle::reference_typed::<crate::ps::process::Process>(
        process_handle,
        0,
        crate::svc::capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(status) => return status,
    };
    if crate::svc::capture::is_user(mode)
        && (info.granted & (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)) == 0
    {
        return STATUS_ACCESS_DENIED;
    }
    let Some(primary) = crate::ps::process::primary_token_of(&process) else {
        return STATUS_NO_TOKEN;
    };
    open(&primary, desired_access, handle_attributes, token_handle)
}

/// [`ZwDuplicateToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicatetoken):
/// a new token that is a copy of the one a handle names, of the type
/// asked, and a handle to it. Its impersonation level is that of the
/// object attributes' quality of service, or the source token's own
/// when there is none; `Token::duplicate_level` says which levels a
/// copy of an impersonation token may have. No access asked for means
/// the access the source handle has. A type that is neither primary
/// nor impersonation is `STATUS_INVALID_PARAMETER`.
pub fn duplicate_token(
    existing_handle: Handle,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    effective_only: u8,
    token_type: u32,
    new_handle: CallerOut<Handle>,
) -> NTSTATUS {
    let new_type = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return STATUS_INVALID_PARAMETER,
    };
    let mode = object_attributes.mode();
    let oa = match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(status) => return status,
    };
    let (attributes, requested) = match oa.as_ref() {
        Some(oa) => (oa.attributes(), oa.qos().map(|q| q.ImpersonationLevel)),
        None => (0, None),
    };
    let sd = match crate::se::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TOKEN_TYPE.generic_mapping_copy(),
        capture::PreviousMode::from_raw(mode),
    ) {
        Ok(sd) => sd,
        Err(status) => return status,
    };
    let rq = Requestor::from_current_thread();
    let source = match lookup_token::<TokenDuplicate>(existing_handle, &rq) {
        Ok(found) => found,
        Err(status) => return status,
    };
    let granted = source.granted_access();
    match source.token().duplicate_level(new_type, requested) {
        Err(_) => STATUS_BAD_IMPERSONATION_LEVEL,
        Ok(level) => match source.duplicate(new_type, level, effective_only != 0) {
            None => STATUS_INSUFFICIENT_RESOURCES,
            Some(held) => {
                if let Some(ref sd_bytes) = sd
                    && !crate::ob::security::set_typed(&held, sd_bytes)
                {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                let access = if desired_access == 0 {
                    granted
                } else {
                    desired_access
                };
                open_created(&held, access, attributes, new_handle)
            }
        },
    }
}

/// [`ZwQueryInformationToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryinformationtoken):
/// what the token a handle names answers for `class`, in the caller's
/// buffer (`nk_se::information::token_information_buffer`). In
/// Windows' order: a class there is not is refused before the handle
/// is looked at; a class this token has no answer for
/// (`STATUS_INVALID_INFO_CLASS`) leaves `*return_length` alone; else
/// `*return_length` is the length the answer takes, whether or not it
/// fits (`STATUS_BUFFER_TOO_SMALL`).
pub fn query_information_token(
    token_handle: Handle,
    class: u32,
    buffer: CallerOutBuf,
    length: u32,
    return_length: CallerOut<u32>,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_QUERY_SOURCE: u32 = 0x0010;
    let mode = return_length.mode();
    if !class_known(class) {
        if crate::kd::trace_miss() && !crate::svc::capture::is_user(mode) {
            kprintln!("se-miss: ZwQueryInformationToken(class={class}) -> InvalidInfoClass");
        }
        return STATUS_INVALID_INFO_CLASS;
    }
    let req_access = if class == 7 {
        TOKEN_QUERY_SOURCE
    } else {
        TOKEN_QUERY
    };
    let source = match referenced_token(token_handle, req_access) {
        Ok((source, _)) => source,
        Err(status) => return status,
    };
    if class == 12
    /* TokenSessionId */
    {
        let sid = source.session_id().to_le_bytes();
        if let Err(status) = return_length.write(sid.len() as u32) {
            return status;
        }
        if sid.len() > length as usize {
            return STATUS_BUFFER_TOO_SMALL;
        }
        return match buffer.copy_from_slice(&sid) {
            Ok(()) => STATUS_SUCCESS,
            Err(status) => status,
        };
    }
    let snap = source.snapshot();
    match token_information_buffer(&snap, class, buffer.addr() as u64) {
        Err(nk_se::information::QueryError::NotFound) => STATUS_NOT_FOUND,
        Err(nk_se::information::QueryError::InvalidInfoClass) => STATUS_INVALID_INFO_CLASS,
        Ok(answer) => {
            if let Err(status) = return_length.write(answer.len() as u32) {
                return status;
            }
            if answer.len() > length as usize {
                STATUS_BUFFER_TOO_SMALL
            } else {
                match buffer.copy_from_slice(&answer) {
                    Ok(()) => STATUS_SUCCESS,
                    Err(status) => status,
                }
            }
        }
    }
}

/// `NtQuerySecurityAttributesToken`: NK does not attach security attributes
/// to tokens. When querying specific named attributes (`number_of_attributes > 0`),
/// returns `STATUS_NOT_FOUND` (matching Windows when the named attribute is
/// absent, as expected by `ntdll!LdrpInitializeProcess`). When enumerating all
/// attributes (`attributes == NULL && number_of_attributes == 0`), returns an
/// empty `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` (`Version = 1, AttributeCount = 0`).
pub fn query_security_attributes_token(
    token_handle: Handle,
    attributes: CallerInBuf,
    number_of_attributes: u32,
    buffer: CallerOutBuf,
    length: u32,
    return_length: CallerOut<u32>,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    if let Err(st) = referenced_token(token_handle, TOKEN_QUERY) {
        return st;
    }
    if attributes.is_null() && number_of_attributes == 0 {
        const EMPTY_LEN: u32 = 16;
        if !return_length.is_null()
            && let Err(st) = return_length.write(EMPTY_LEN)
        {
            return st;
        }
        if length < EMPTY_LEN {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let mut out = [0u8; EMPTY_LEN as usize];
        out[0..2].copy_from_slice(&1u16.to_le_bytes()); // Version = 1
        return match buffer.copy_from_slice(&out) {
            Ok(()) => STATUS_SUCCESS,
            Err(st) => st,
        };
    }
    if !return_length.is_null()
        && let Err(st) = return_length.write(0u32)
    {
        return st;
    }
    STATUS_NOT_FOUND
}

/// `NtOpenProcessToken`: open the primary token of `process_handle`.
pub fn open_process_token(
    process_handle: Handle,
    desired_access: u32,
    token_handle: CallerOut<Handle>,
) -> NTSTATUS {
    open_process_token_ex(process_handle, desired_access, 0, token_handle)
}

/// `NtOpenThreadToken`: open the impersonation token of `thread_handle`.
pub fn open_thread_token(
    thread_handle: Handle,
    desired_access: u32,
    open_as_self: u8,
    token_handle: CallerOut<Handle>,
) -> NTSTATUS {
    super::impersonate::open_thread_token_ex(
        thread_handle,
        desired_access,
        open_as_self,
        0,
        token_handle,
    )
}

/// `NtAdjustPrivilegesToken`: enable or disable privileges held by `token_handle`.
pub fn adjust_privileges_token(
    token_handle: Handle,
    disable_all_privileges: u8,
    new_state: CallerInBuf,
    buffer_length: u32,
    previous_state: CallerOutBuf,
    return_length: CallerOut<u32>,
) -> NTSTATUS {
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_QUERY: u32 = 0x0008;
    const STATUS_NOT_ALL_ASSIGNED: NTSTATUS = 0x0000_0106;
    const MAX_PRIVS: usize = 64;

    let mode = new_state.mode();
    let (source, granted) = match referenced_token(token_handle, 0) {
        Ok(s) => s,
        Err(st) => return st,
    };
    if crate::svc::capture::is_user(mode) {
        if (granted & TOKEN_ADJUST_PRIVILEGES) == 0 {
            return STATUS_ACCESS_DENIED;
        }
        if !previous_state.is_null() && (granted & TOKEN_QUERY) == 0 {
            return STATUS_ACCESS_DENIED;
        }
    }

    let mut reqs: alloc::vec::Vec<(u64, u32)> = alloc::vec::Vec::new();
    if disable_all_privileges == 0 {
        if new_state.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let count = match new_state.read::<u32>() {
            Ok(c) => c as usize,
            Err(st) => return st,
        };
        if count > MAX_PRIVS {
            return STATUS_INVALID_PARAMETER;
        }
        for i in 0..count {
            let la = match new_state
                .read_at::<LUID_AND_ATTRIBUTES>(4 + i * size_of::<LUID_AND_ATTRIBUTES>())
            {
                Ok(v) => v,
                Err(st) => return st,
            };
            let luid = u64::from(la.Luid.LowPart) | (u64::from(la.Luid.HighPart as u32) << 32);
            reqs.push((luid, la.Attributes));
        }
    }

    let prev_cap = (!previous_state.is_null()).then_some(buffer_length);
    let ((prev, all_assigned), needed) =
        match source.adjust_privileges(disable_all_privileges != 0, &reqs, prev_cap) {
            token::AdjustPrivilegesOutcome::Applied(res, needed) => (res, needed),
            token::AdjustPrivilegesOutcome::BufferTooSmall(needed) => {
                if !return_length.is_null()
                    && let Err(st) = return_length.write(needed)
                {
                    return st;
                }
                return STATUS_BUFFER_TOO_SMALL;
            }
        };

    if !return_length.is_null()
        && let Err(st) = return_length.write(needed)
    {
        return st;
    }
    if !previous_state.is_null() {
        if buffer_length < needed {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if let Err(st) = previous_state.write(prev.len() as u32) {
            return st;
        }
        for (i, &(luid, attrs)) in prev.iter().enumerate() {
            let la = LUID_AND_ATTRIBUTES {
                Luid: LUID {
                    LowPart: luid as u32,
                    HighPart: (luid >> 32) as i32,
                },
                Attributes: attrs,
            };
            if let Err(st) = previous_state.write_at(4 + i * size_of::<LUID_AND_ATTRIBUTES>(), la) {
                return st;
            }
        }
    }
    if all_assigned {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_ALL_ASSIGNED
    }
}

/// `NtSetInformationToken`: update mutable token fields (`TokenSessionId` = 12,
/// `TokenSessionReference` = 14, `TokenDefaultDacl` = 6, `TokenOwner` = 4,
/// `TokenPrimaryGroup` = 5, `TokenOrigin` = 17, `TokenLinkedToken` = 19,
/// `TokenVirtualizationAllowed` = 23, `TokenVirtualizationEnabled` = 24,
/// `TokenIntegrityLevel` = 25, `TokenUIAccess` = 26, `TokenMandatoryPolicy` = 27).
pub fn set_information_token(
    token_handle: Handle,
    token_information_class: u32,
    token_information: CallerInBuf,
    token_information_length: u32,
) -> NTSTATUS {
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

    let mode = token_information.mode();
    let rq = Requestor::from_current_thread();
    let base = match lookup_token::<NoAccess>(token_handle, &rq) {
        Ok(s) => s,
        Err(st) => return st,
    };
    match token_information_class {
        TOKEN_SESSION_ID => {
            let source = match base.check::<TokenAdjustSessionId>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if rq.is_user() {
                let ok = super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                );
                if ok == 0 {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let sid = match token_information.read::<u32>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            source.set_session_id(sid);
            STATUS_SUCCESS
        }
        TOKEN_MANDATORY_POLICY => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let policy = match token_information.read::<u32>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            if (policy & !0x3) != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            source.set_mandatory_policy(policy);
            STATUS_SUCCESS
        }
        TOKEN_UI_ACCESS => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            // Enabling or modifying UIAccess from user mode requires `SeTcbPrivilege` (SEC-1).
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return STATUS_PRIVILEGE_NOT_HELD;
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let val = match token_information.read::<u32>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            source.set_ui_access(u32::from(val != 0));
            STATUS_SUCCESS
        }
        TOKEN_VIRTUALIZATION_ENABLED => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let val = match token_information.read::<u32>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            source.set_virtualization_enabled(u32::from(val != 0));
            STATUS_SUCCESS
        }
        TOKEN_ORIGIN => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if rq.is_user() {
                let ok = super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                );
                if ok == 0 {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if token_information_length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let origin = match token_information.read::<u64>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            source.set_origin(origin);
            STATUS_SUCCESS
        }
        TOKEN_VIRTUALIZATION_ALLOWED => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return STATUS_PRIVILEGE_NOT_HELD;
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let val = match token_information.read::<u32>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            source.set_virtualization_allowed(u32::from(val != 0));
            STATUS_SUCCESS
        }
        TOKEN_INTEGRITY_LEVEL => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if token_information_length < 16 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // `TOKEN_MANDATORY_LABEL`: `{ Label: SID_AND_ATTRIBUTES }`.
            let label = match token_information.capture::<SID_AND_ATTRIBUTES>() {
                Ok(b) => b,
                Err(st) => return st,
            };
            let sid_buf = label.nested_self_delimited(fields::SID_AND_ATTRIBUTES_SID);
            if sid_buf.is_null() {
                return STATUS_INVALID_SID;
            }
            let sid = match sid_buf.capture_sid() {
                Ok(s) => s,
                Err(st) => return st,
            };
            // Mandatory label SID must be `S-1-16-<rid>` (authority 16, 1 sub-authority).
            if sid.len() != 12 || nk_se::sid::authority(&sid) != [0, 0, 0, 0, 0, 16] || sid[1] != 1
            {
                return STATUS_INVALID_SID;
            }
            let new_rid = u32::from_le_bytes([sid[8], sid[9], sid[10], sid[11]]);
            // Windows: lowering integrity requires only `TOKEN_ADJUST_DEFAULT`;
            // raising above the current level requires `SeRelabelPrivilege` or
            // `SeTcbPrivilege` (used by `lsass.exe`/`services.exe`, where
            // `SeRelabelPrivilege` is held disabled in the System token).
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
                return STATUS_PRIVILEGE_NOT_HELD;
            }
            STATUS_SUCCESS
        }
        TOKEN_OWNER => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if token_information_length < size_of::<TOKEN_OWNER>() as u32 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let owner_cap = match token_information.capture::<TOKEN_OWNER>() {
                Ok(b) => b,
                Err(st) => return st,
            };
            let sid_buf = owner_cap.nested_self_delimited(fields::TOKEN_OWNER_SID);
            if sid_buf.is_null() {
                return STATUS_INVALID_OWNER;
            }
            let sid = match sid_buf.capture_sid() {
                Ok(s) => s,
                Err(st) => return st,
            };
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
                return STATUS_INVALID_OWNER;
            }
            source.set_owner(sid);
            STATUS_SUCCESS
        }
        TOKEN_PRIMARY_GROUP => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if token_information_length < size_of::<TOKEN_PRIMARY_GROUP>() as u32 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let pg_cap = match token_information.capture::<TOKEN_PRIMARY_GROUP>() {
                Ok(b) => b,
                Err(st) => return st,
            };
            let sid_buf = pg_cap.nested_self_delimited(fields::TOKEN_PRIMARY_GROUP_SID);
            if sid_buf.is_null() {
                return STATUS_INVALID_PRIMARY_GROUP;
            }
            let sid = match sid_buf.capture_sid() {
                Ok(s) => s,
                Err(st) => return st,
            };
            source.set_primary_group(sid);
            STATUS_SUCCESS
        }
        TOKEN_DEFAULT_DACL => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if token_information_length < size_of::<TOKEN_DEFAULT_DACL>() as u32 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let dacl_cap = match token_information.capture::<TOKEN_DEFAULT_DACL>() {
                Ok(b) => b,
                Err(st) => return st,
            };
            let acl_buf = dacl_cap.nested_self_delimited(fields::TOKEN_DEFAULT_DACL_ACL);
            let dacl = if acl_buf.is_null() {
                None
            } else {
                match acl_buf.capture_acl() {
                    Ok(a) => Some(a),
                    Err(st) => return st,
                }
            };
            source.set_default_dacl(dacl);
            STATUS_SUCCESS
        }
        TOKEN_SESSION_REFERENCE => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return STATUS_PRIVILEGE_NOT_HELD;
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let val = match token_information.read::<u32>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            source.set_session_reference(val);
            STATUS_SUCCESS
        }
        TOKEN_LINKED_TOKEN => {
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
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
                return STATUS_PRIVILEGE_NOT_HELD;
            }
            if token_information_length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let raw_handle = match token_information.read::<u64>() {
                Ok(h) => h,
                Err(st) => return st,
            };
            let linked_h = Handle::from_u64(raw_handle);
            if linked_h.is_null() {
                source.set_linked_token(None);
            } else {
                let linked = match lookup_token::<TokenQuery>(linked_h, &rq) {
                    Ok(t) => t.into_inner(),
                    Err(st) => return st,
                };
                source.set_linked_token(Some(linked));
            }
            STATUS_SUCCESS
        }
        TOKEN_AUDIT_POLICY => {
            // Windows requires `SeTcbPrivilege` to set `TokenAuditPolicy`
            // (and permits `token_information_length == 0` to clear policy).
            let source = match base.check::<TokenAdjustDefault>(&rq) {
                Ok(s) => s,
                Err(st) => return st,
            };
            if rq.is_user()
                && super::access::SeSinglePrivilegeCheck(
                    LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return STATUS_PRIVILEGE_NOT_HELD;
            }
            if token_information_length == 0 {
                source.set_audit_policy(None);
            } else {
                let len = token_information_length as usize;
                if len > 64 * 1024 {
                    return STATUS_INVALID_PARAMETER;
                }
                let bytes = match token_information.capture_bytes(len) {
                    Ok(b) => b,
                    Err(st) => return st,
                };
                source.set_audit_policy(Some(bytes));
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtCompareTokens`: compare two tokens for security equivalence (user SID,
/// token type, session, and group/privilege sets).
pub fn compare_tokens(
    first_token_handle: Handle,
    second_token_handle: Handle,
    equal: CallerOut<u8>,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    if equal.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (a, _) = match referenced_token(first_token_handle, TOKEN_QUERY) {
        Ok(s) => s,
        Err(st) => return st,
    };
    let (b, _) = match referenced_token(second_token_handle, TOKEN_QUERY) {
        Ok(s) => s,
        Err(st) => return st,
    };
    let ta = a.snapshot();
    let tb = b.snapshot();
    let same = ta.user == tb.user
        && ta.session_id == tb.session_id
        && ta.groups == tb.groups
        && ta.privileges == tb.privileges
        && ta.is_restricted() == tb.is_restricted()
        && ta.restricted_sids == tb.restricted_sids
        && ta.write_restricted == tb.write_restricted;
    match equal.write(u8::from(same)) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtPrivilegeCheck`: check whether `client_token` holds the privileges
/// requested in `required_privileges` and write `1`/`0` to `result`.
pub fn privilege_check(
    client_token: Handle,
    required_privileges: CallerInOutBuf,
    result: CallerOut<u8>,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    if required_privileges.is_null() || result.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (tok_ref, _) = match referenced_token(client_token, TOKEN_QUERY) {
        Ok(s) => s,
        Err(st) => return st,
    };
    let priv_count =
        match required_privileges.read_at::<u32>(offset_of!(PRIVILEGE_SET, PrivilegeCount)) {
            Ok(v) => v,
            Err(st) => return st,
        };
    let control = match required_privileges.read_at::<u32>(offset_of!(PRIVILEGE_SET, Control)) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let count = (priv_count as usize).min(64);
    let any_mode = (control & 1) == 0; // PRIVILEGE_SET_ALL_NECESSARY = 1
    let mut matched = 0usize;
    let base_off = offset_of!(PRIVILEGE_SET, Privilege);
    for i in 0..count {
        let off = base_off + i * size_of::<LUID_AND_ATTRIBUTES>();
        let mut entry = match required_privileges.read_at::<LUID_AND_ATTRIBUTES>(off) {
            Ok(e) => e,
            Err(st) => return st,
        };
        let luid = (u64::from(entry.Luid.HighPart as u32) << 32) | u64::from(entry.Luid.LowPart);
        if tok_ref.privilege_enabled(luid) {
            matched += 1;
            entry.Attributes |= 0x8000_0000; // SE_PRIVILEGE_USED_FOR_ACCESS
            let _ = required_privileges.write_at(off, entry);
        }
    }
    let ok = if count == 0 {
        true
    } else if any_mode {
        matched > 0
    } else {
        matched == count
    };
    match result.write(u8::from(ok)) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtFilterToken`: create a filtered duplicate of `existing_token_handle`
/// (imported by `winlogon.exe`, `kernelbase.dll`).
///
/// Supports `DISABLE_MAX_PRIVILEGE`, `SANDBOX_INERT`, `LUA_TOKEN`,
/// `WRITE_RESTRICTED`, `sids_to_disable`, `privileges_to_delete`, and
/// `restricted_sids` (dual-pass restricted access checks).
pub fn filter_token(
    existing_token_handle: Handle,
    flags: u32,
    sids_to_disable: CallerInBuf,
    privileges_to_delete: CallerInBuf,
    restricted_sids: CallerInBuf,
    new_token_handle: CallerOut<Handle>,
) -> NTSTATUS {
    const TOKEN_DUPLICATE: u32 = 0x0002;
    if new_token_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = new_token_handle.mode();
    let (tok_ref, granted) = match referenced_token(existing_token_handle, TOKEN_DUPLICATE) {
        Ok(s) => s,
        Err(st) => return st,
    };
    if crate::svc::capture::is_user(mode) && (granted & TOKEN_DUPLICATE) == 0 {
        return STATUS_ACCESS_DENIED;
    }
    if (flags & !token::FILTER_VALID_FLAGS) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut restricted_list: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    if !restricted_sids.is_null() {
        let count = match restricted_sids.read::<u32>() {
            Ok(c) if (c as usize) <= 1024 => c as usize,
            Ok(_) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        let base_off = offset_of!(TOKEN_GROUPS, Groups);
        for i in 0..count {
            let entry = match restricted_sids
                .capture_at::<SID_AND_ATTRIBUTES>(base_off + i * size_of::<SID_AND_ATTRIBUTES>())
            {
                Ok(b) => b,
                Err(st) => return st,
            };
            let sid_buf = entry.nested_self_delimited(fields::SID_AND_ATTRIBUTES_SID);
            let sid = match sid_buf.capture_sid() {
                Ok(s) => s,
                Err(st) => return st,
            };
            if restricted_list.try_reserve(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            restricted_list.push(sid);
        }
    }
    if (flags & token::FILTER_WRITE_RESTRICTED) != 0 && restricted_list.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut disable_list: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    if !sids_to_disable.is_null() {
        let count = match sids_to_disable.read::<u32>() {
            Ok(c) if (c as usize) <= 1024 => c as usize,
            Ok(_) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        let base_off = offset_of!(TOKEN_GROUPS, Groups);
        for i in 0..count {
            let entry = match sids_to_disable
                .capture_at::<SID_AND_ATTRIBUTES>(base_off + i * size_of::<SID_AND_ATTRIBUTES>())
            {
                Ok(b) => b,
                Err(st) => return st,
            };
            let sid_buf = entry.nested_self_delimited(fields::SID_AND_ATTRIBUTES_SID);
            if sid_buf.is_null() {
                continue;
            }
            let sid = match sid_buf.capture_sid() {
                Ok(s) => s,
                Err(st) => return st,
            };
            if disable_list.try_reserve(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            disable_list.push(sid);
        }
    }
    let mut delete_privs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    if !privileges_to_delete.is_null() {
        let count = match privileges_to_delete.read::<u32>() {
            Ok(c) if (c as usize) <= 1024 => c as usize,
            Ok(_) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        for i in 0..count {
            let luid = match privileges_to_delete.read_at::<u64>(4 + i * 12) {
                Ok(v) => v,
                Err(st) => return st,
            };
            if delete_privs.try_reserve(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            delete_privs.push(luid);
        }
    }
    let new_body = match tok_ref.filter(flags, &disable_list, &delete_privs, &restricted_list) {
        Ok(b) => b,
        Err(st) => return st,
    };
    open_created(&new_body, granted, 0, new_token_handle)
}

/// `NtCreateToken`: create a new primary or impersonation access token
/// (`lsasrv.dll`, `samsrv.dll`, `winlogon.exe`). Requires `SeCreateTokenPrivilege`
/// for user-mode callers.
#[allow(clippy::too_many_arguments)]
pub fn create_token(
    token_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    token_type: u32,
    authentication_id: CallerIn<LUID>,
    expiration_time: CallerIn<i64>,
    user: CallerInBuf,
    groups: CallerInBuf,
    privileges: CallerInBuf,
    owner: CallerInBuf,
    primary_group: CallerInBuf,
    default_dacl: CallerInBuf,
    source: CallerInBuf,
) -> NTSTATUS {
    let absent = capture::Unsupported::absent();
    create_token_ex(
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

/// `NtCreateTokenEx`: extended token creation (`lsasrv.dll`). Requires
/// `SeCreateTokenPrivilege` for user-mode callers.
#[allow(clippy::too_many_arguments)]
pub fn create_token_ex(
    token_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    token_type: u32,
    authentication_id: CallerIn<LUID>,
    expiration_time: CallerIn<i64>,
    user: CallerInBuf,
    groups: CallerInBuf,
    privileges: CallerInBuf,
    user_attributes: capture::Unsupported,
    device_attributes: capture::Unsupported,
    device_groups: capture::Unsupported,
    mandatory_policy: capture::Unsupported,
    owner: CallerInBuf,
    primary_group: CallerInBuf,
    default_dacl: CallerInBuf,
    _source: CallerInBuf,
) -> NTSTATUS {
    if let Err(st) = user_attributes
        .reject_if_present()
        .and_then(|()| device_attributes.reject_if_present())
        .and_then(|()| device_groups.reject_if_present())
        .and_then(|()| mandatory_policy.reject_if_present())
    {
        return st;
    }
    let mode = token_handle.mode();
    if token_handle.is_null()
        || authentication_id.is_null()
        || expiration_time.is_null()
        || user.is_null()
        || groups.is_null()
        || privileges.is_null()
        || primary_group.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    if crate::svc::capture::is_user(mode)
        && super::access::SeSinglePrivilegeCheck(
            LUID {
                LowPart: nk_se::token::SE_CREATE_TOKEN_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        ) == 0
    {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    let ttype = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return STATUS_INVALID_PARAMETER_4,
    };
    let oa = if object_attributes.is_null() {
        None
    } else {
        match object_attributes.capture_oa() {
            Ok(oa) => oa,
            Err(st) => return st,
        }
    };
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let imp_level = oa
        .as_ref()
        .and_then(|a| a.qos())
        .map_or(nk_se::token::SECURITY_IMPERSONATION, |q| {
            q.ImpersonationLevel
        });
    let captured_sd = match oa.as_ref() {
        Some(a) => match a.security_descriptor() {
            Ok(sd) => sd,
            Err(st) => return st,
        },
        None => None,
    };
    let auth_luid = match authentication_id.read() {
        Ok(l) => (u64::from(l.HighPart as u32) << 32) | u64::from(l.LowPart),
        Err(st) => return st,
    };
    let exp = match expiration_time.read() {
        Ok(e) => e,
        Err(st) => return st,
    };

    // Capture `TOKEN_USER`: `SID_AND_ATTRIBUTES { Sid: *mut c_void, Attributes: u32 }`.
    let user_entry = match user.capture::<SID_AND_ATTRIBUTES>() {
        Ok(b) => b,
        Err(st) => return st,
    };
    let user_attrs = user_entry.Attributes;
    let user_sid = match user_entry
        .nested_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
        .capture_sid()
    {
        Ok(s) => s,
        Err(st) => return st,
    };

    // Capture `TOKEN_GROUPS`.
    let grp_count = match groups.read::<u32>() {
        Ok(c) if c <= 1024 => c as usize,
        Ok(_) => return STATUS_INVALID_PARAMETER,
        Err(st) => return st,
    };
    let mut cap_groups = alloc::vec::Vec::new();
    let grp_base = offset_of!(TOKEN_GROUPS, Groups);
    for i in 0..grp_count {
        let entry_off = grp_base + i * size_of::<SID_AND_ATTRIBUTES>();
        let entry = match groups.capture_at::<SID_AND_ATTRIBUTES>(entry_off) {
            Ok(b) => b,
            Err(st) => return st,
        };
        let attrs = entry.Attributes;
        let sid = match entry
            .nested_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
            .capture_sid()
        {
            Ok(s) => s,
            Err(st) => return st,
        };
        cap_groups.push(nk_se::token::SidAndAttributes {
            sid,
            attributes: attrs,
        });
    }

    // Capture `TOKEN_PRIVILEGES`.
    let priv_count = match privileges.read::<u32>() {
        Ok(c) if c <= 1024 => c as usize,
        Ok(_) => return STATUS_INVALID_PARAMETER,
        Err(st) => return st,
    };
    let mut cap_privs = alloc::vec::Vec::new();
    let priv_base = offset_of!(TOKEN_PRIVILEGES, Privileges);
    for i in 0..priv_count {
        let entry_off = priv_base + i * size_of::<LUID_AND_ATTRIBUTES>();
        let entry = match privileges.read_at::<LUID_AND_ATTRIBUTES>(entry_off) {
            Ok(e) => e,
            Err(st) => return st,
        };
        let luid = (u64::from(entry.Luid.HighPart as u32) << 32) | u64::from(entry.Luid.LowPart);
        cap_privs.push(nk_se::token::Privilege {
            luid,
            attributes: entry.Attributes,
        });
    }

    // Capture `TOKEN_PRIMARY_GROUP` (`PSID` at offset 0).
    let pg_cap = match primary_group.capture::<TOKEN_PRIMARY_GROUP>() {
        Ok(b) => b,
        Err(st) => return st,
    };
    let pg_sid = match pg_cap
        .nested_self_delimited(fields::TOKEN_PRIMARY_GROUP_SID)
        .capture_sid()
    {
        Ok(s) => s,
        Err(st) => return st,
    };

    // Capture optional `TOKEN_OWNER` (`PSID` at offset 0; defaults to user SID).
    let owner_sid = if owner.is_null() {
        user_sid.clone()
    } else {
        let op_cap = match owner.capture::<TOKEN_OWNER>() {
            Ok(b) => b,
            Err(st) => return st,
        };
        let op = op_cap.nested_self_delimited(fields::TOKEN_OWNER_SID);
        if op.is_null() {
            user_sid.clone()
        } else {
            match op.capture_sid() {
                Ok(s) => s,
                Err(st) => return st,
            }
        }
    };

    // Capture optional `TOKEN_DEFAULT_DACL` (`PACL` at offset 0).
    let dacl = if default_dacl.is_null() {
        None
    } else {
        let dp_cap = match default_dacl.capture::<TOKEN_DEFAULT_DACL>() {
            Ok(b) => b,
            Err(st) => return st,
        };
        let dp = dp_cap.nested_self_delimited(fields::TOKEN_DEFAULT_DACL_ACL);
        if dp.is_null() {
            None
        } else {
            match dp.capture_acl() {
                Ok(b) => Some(b),
                Err(st) => return st,
            }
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
    // Assign the new token's security descriptor using `new_tok` as the default
    // owner/group/DACL (with `kernel_mode: true` because `SeCreateTokenPrivilege`
    // was already checked, allowing `lsass.exe` to assign another account's SID
    // as the token object's owner).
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
            Err(nk_se::assign::AssignError::InvalidOwner) => return STATUS_INVALID_OWNER,
            Err(nk_se::assign::AssignError::PrivilegeNotHeld) => return STATUS_PRIVILEGE_NOT_HELD,
            Err(nk_se::assign::AssignError::InvalidAcl) => return STATUS_INVALID_ACL,
        }
    } else {
        None
    };
    let Some(new_body) = token::create(new_tok) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if let Some(ref sd_bytes) = sd
        && !crate::ob::security::set_typed(&new_body, sd_bytes)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let grant = if desired_access == 0 {
        0x000F_01FF // TOKEN_ALL_ACCESS
    } else {
        desired_access
    };
    open_created(&new_body, grant, oa_attrs, token_handle)
}

/// `NtCreateLowBoxToken`: create a LowBox / AppContainer duplicate of
/// `existing_token_handle` (`wininit.exe`, `winlogon.exe`, `svchost.exe`).
#[allow(clippy::too_many_arguments)]
pub fn create_low_box_token(
    token_handle: CallerOut<Handle>,
    existing_token_handle: Handle,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    package_sid: CallerSelfDelimited,
    capability_count: u32,
    capabilities: capture::Unsupported,
    _handle_count: u32,
    _handles: CallerIn<Handle>,
) -> NTSTATUS {
    if capability_count != 0
        && let Err(st) = capabilities.reject_if_present()
    {
        return st;
    }
    const TOKEN_DUPLICATE: u32 = 0x0002;
    let mode = token_handle.mode();
    if token_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (tok_ref, granted) = match referenced_token(existing_token_handle, TOKEN_DUPLICATE) {
        Ok(s) => s,
        Err(st) => return st,
    };
    if crate::svc::capture::is_user(mode) && (granted & TOKEN_DUPLICATE) == 0 {
        return STATUS_ACCESS_DENIED;
    }
    let oa = if object_attributes.is_null() {
        None
    } else {
        match object_attributes.capture_oa() {
            Ok(oa) => oa,
            Err(st) => return st,
        }
    };
    let oa_attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let sd = match crate::se::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::TOKEN_TYPE.generic_mapping_copy(),
        capture::PreviousMode::from_raw(mode),
    ) {
        Ok(sd) => sd,
        Err(st) => return st,
    };
    let mut copy = tok_ref.snapshot();
    let parent_id = copy.token_id;
    let orig = tok_ref.origin();
    copy.token_id = token::allocate_luid();
    copy.modified_id = token::allocate_luid();
    if !package_sid.is_null() {
        let pkg = match package_sid.capture_sid() {
            Ok(p) => p,
            Err(st) => return st,
        };
        // Validate that `package_sid` is a real AppContainer package SID
        // (`S-1-15-2-*`, 8 or 12 sub-authorities) and store it separately from
        // regular enabled groups so an unprivileged caller can never inject
        // `S-1-5-18` or `S-1-5-32-544` into `copy.groups` (SEC-1).
        match nk_se::sid::app_container_sid_type(&pkg) {
            nk_se::sid::AppContainerSidType::Parent | nk_se::sid::AppContainerSidType::Child => {}
            _ => return STATUS_INVALID_PARAMETER,
        }
        copy.is_appcontainer = true;
        copy.package_sid = Some(pkg);
        // Strip elevated privileges and disable administrative/owner groups in
        // the LowBox token (matching Windows AppContainer derivation).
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
    let Some(new_body) = token::create(copy) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if let Some(ref sd_bytes) = sd
        && !crate::ob::security::set_typed(&new_body, sd_bytes)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    new_body.set_parent(parent_id, orig);
    let grant = if desired_access == 0 {
        granted
    } else {
        object::TOKEN_TYPE.resolve_access(desired_access)
    };
    open_created(&new_body, grant, oa_attrs, token_handle)
}

/// `NtAdjustGroupsToken`: enable/disable non-mandatory groups in `token_handle`
/// (`svchost.exe`).
pub fn adjust_groups_token(
    token_handle: Handle,
    reset_to_default: u8,
    new_state: CallerInBuf,
    buffer_length: u32,
    previous_state: CallerOutBuf,
    return_length: CallerOut<u32>,
) -> NTSTATUS {
    const TOKEN_ADJUST_GROUPS: u32 = 0x0040;
    const TOKEN_QUERY: u32 = 0x0008;
    const STATUS_NOT_ALL_ASSIGNED: NTSTATUS = 0x0000_0106;
    const MAX_GROUPS: usize = 1024;

    let mode = new_state.mode();
    let (tok_ref, granted) = match referenced_token(token_handle, 0) {
        Ok(s) => s,
        Err(st) => return st,
    };
    if crate::svc::capture::is_user(mode) {
        if (granted & TOKEN_ADJUST_GROUPS) == 0 {
            return STATUS_ACCESS_DENIED;
        }
        if !previous_state.is_null() && (granted & TOKEN_QUERY) == 0 {
            return STATUS_ACCESS_DENIED;
        }
    }

    let mut reqs: alloc::vec::Vec<(alloc::vec::Vec<u8>, u32)> = alloc::vec::Vec::new();
    if reset_to_default == 0 {
        if new_state.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let count = match new_state.read::<u32>() {
            Ok(c) if (c as usize) <= MAX_GROUPS => c as usize,
            Ok(_) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        let grp_base = offset_of!(TOKEN_GROUPS, Groups);
        for i in 0..count {
            let entry_off = grp_base + i * size_of::<SID_AND_ATTRIBUTES>();
            let entry = match new_state.capture_at::<SID_AND_ATTRIBUTES>(entry_off) {
                Ok(b) => b,
                Err(st) => return st,
            };
            let attrs = entry.Attributes;
            let sid = match entry
                .nested_self_delimited(fields::SID_AND_ATTRIBUTES_SID)
                .capture_sid()
            {
                Ok(s) => s,
                Err(st) => return st,
            };
            reqs.push((sid, attrs));
        }
    }

    let prev_cap = (!previous_state.is_null()).then_some(buffer_length);
    let ((prev, all_assigned), needed) =
        match tok_ref.adjust_groups(reset_to_default != 0, &reqs, prev_cap) {
            token::AdjustGroupsOutcome::Applied(res, needed) => (res, needed),
            token::AdjustGroupsOutcome::BufferTooSmall(needed) => {
                if !return_length.is_null()
                    && let Err(st) = return_length.write(needed)
                {
                    return st;
                }
                return STATUS_BUFFER_TOO_SMALL;
            }
            token::AdjustGroupsOutcome::Error(st) => return st,
        };

    let header_bytes = 8 + prev.len() * 16;
    if !return_length.is_null()
        && let Err(st) = return_length.write(needed)
    {
        return st;
    }
    if !previous_state.is_null() {
        if buffer_length < needed {
            return STATUS_BUFFER_TOO_SMALL;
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
        if let Err(st) = previous_state.copy_from_slice(&out) {
            return st;
        }
    }
    if all_assigned {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_ALL_ASSIGNED
    }
}

/// `NtGetCachedSigningLevel`: NK does not maintain a code-integrity signing
/// level EA cache (and FAT32 does not store EAs); validate the file handle and
/// report `STATUS_NOT_SUPPORTED` per contract.
pub fn get_cached_signing_level(
    file: Handle,
    _flags: CallerOut<u32>,
    _signing_level: CallerOut<u8>,
    _thumbprint: CallerOut<u8>,
    _thumbprint_size: CallerOut<u32>,
    _thumbprint_algorithm: CallerOut<u32>,
) -> NTSTATUS {
    let hmode = crate::svc::capture::handle_mode(_flags.mode());
    if let Err(st) = handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(file, 0, hmode) {
        return st;
    }
    STATUS_NOT_SUPPORTED
}

/// `NtSetCachedSigningLevel`: NK does not maintain a code-integrity signing
/// level cache; report `STATUS_NOT_SUPPORTED` per contract.
pub fn NtSetCachedSigningLevel(
    _flags: u32,
    _input_signing_level: u8,
    _source_files: capture::Unsupported,
    _source_file_count: u32,
    _target_file: Handle,
) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// `NtCompareSigningLevels`: compare two signing levels (`STATUS_SUCCESS` when
/// `first >= second`, else `STATUS_INVALID_IMAGE_HASH`).
pub extern "C" fn NtCompareSigningLevels(first: u8, second: u8) -> NTSTATUS {
    if first >= second {
        STATUS_SUCCESS
    } else {
        0xC000_0428_u32 as i32 // STATUS_INVALID_IMAGE_HASH
    }
}

pub use crate::svc::zw::{ZwDuplicateToken, ZwOpenProcessTokenEx, ZwQueryInformationToken};
