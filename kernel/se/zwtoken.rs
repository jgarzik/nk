//! Tokens by handle: the `Zw` calls a driver makes to open a token,
//! copy one and ask it about itself.
//!
//! The caller is kernel mode: a handle's access is not checked, and
//! every handle opened is a kernel handle or the System process's own,
//! as the attributes ask (`ob::handle`).

use super::token;
use crate::ob::handle::{self, ObOpenObjectByPointer};
use crate::ob::object::{self, ObRef};
use core::ffi::c_void;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_se::information::{class_known, token_information_buffer};
use nk_se::token::TokenType;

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
///
/// # Safety
/// `token` is a newly created referenced token object; `opened` is writable.
pub(super) unsafe fn open_created(
    token: *mut token::TokenBody,
    access: u32,
    attributes: u32,
    opened: *mut Handle,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let granted = object::TOKEN_TYPE.resolve_access(access);
    let kernel_handle = handle::is_kernel_handle_open(mode, attributes);
    // SAFETY: `token` is live and referenced by the caller.
    let raw = match unsafe {
        handle::open_with(
            token.cast(),
            granted,
            nk_ob::handles::Attributes {
                inherit: (attributes & nk_ntabi::ob::OBJ_INHERIT) != 0,
                protect_from_close: (attributes & nk_ntabi::ob::OBJ_PROTECT_CLOSE) != 0,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(status) => return status,
    };
    // SAFETY: per the contract; fault-protected for `UserMode`.
    if let Err(err) = unsafe { crate::svc::capture::write(opened, Handle::from_u64(raw), mode) } {
        let _ = handle::close_for(raw, crate::svc::capture::handle_mode(mode));
        return err;
    }
    STATUS_SUCCESS
}

/// A handle to `token` with `access` and the attributes given, written
/// to `*opened`. Enforces `SeAccessCheck` for `UserMode` callers via
/// `ObOpenObjectByPointer`.
///
/// # Safety
/// `token` is a token object the caller holds a reference to; `opened`
/// is writable for a handle.
pub(super) unsafe fn open(
    token: *mut token::TokenBody,
    access: u32,
    attributes: u32,
    opened: *mut Handle,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let mut handle = Handle::NULL;
    // SAFETY: per the contract; write handle into a kernel local first, then
    // write back fault-safely when `UserMode`.
    let status = unsafe {
        ObOpenObjectByPointer(
            token.cast(),
            attributes,
            core::ptr::null_mut(),
            access,
            &raw const object::TOKEN_TYPE,
            mode,
            &raw mut handle,
        )
    };
    if status != STATUS_SUCCESS {
        return status;
    }
    // SAFETY: per the contract; fault-protected for `UserMode`.
    if let Err(err) = unsafe { crate::svc::capture::write(opened, handle, mode) } {
        let _ = handle::close_for(handle.as_u64(), crate::svc::capture::handle_mode(mode));
        return err;
    }
    STATUS_SUCCESS
}

/// [`ZwOpenProcessTokenEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenprocesstokenex):
/// a handle to the primary token of the process a handle names.
///
/// # Safety
/// `token_handle` is writable for a handle.
pub unsafe extern "C" fn NtOpenProcessTokenEx(
    process_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
    token_handle: *mut Handle,
) -> NTSTATUS {
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let mode = crate::svc::capture::mode();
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
    // SAFETY: per the contract; `primary` owns a live token reference.
    unsafe {
        open(
            primary.as_ptr(),
            desired_access,
            handle_attributes,
            token_handle,
        )
    }
}

/// [`ZwDuplicateToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwduplicatetoken):
/// a new token that is a copy of the one a handle names, of the type
/// asked, and a handle to it. Its impersonation level is that of the
/// object attributes' quality of service, or the source token's own
/// when there is none; `Token::duplicate_level` says which levels a
/// copy of an impersonation token may have. No access asked for means
/// the access the source handle has. A type that is neither primary
/// nor impersonation is `STATUS_INVALID_PARAMETER`.
///
/// # Safety
/// `object_attributes` is null or points to object attributes, whose
/// quality of service is null or points to one; `new_handle` is
/// writable for a handle.
pub unsafe extern "C" fn NtDuplicateToken(
    existing_handle: Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    effective_only: u8,
    token_type: u32,
    new_handle: *mut Handle,
) -> NTSTATUS {
    let new_type = match token_type {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation,
        _ => return STATUS_INVALID_PARAMETER,
    };
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let (attributes, requested, sd_ptr) =
        match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => (
                oa.attributes,
                oa.qos.map(|q| q.ImpersonationLevel),
                oa.security_descriptor,
            ),
            Ok(None) => (0, None, core::ptr::null_mut()),
            Err(status) => return status,
        };
    // SAFETY: `sd_ptr` satisfies `mode`; `TOKEN_TYPE.generic_mapping()` is static.
    let sd = match unsafe {
        crate::se::assign_created_sd(sd_ptr, false, object::TOKEN_TYPE.generic_mapping(), mode)
    } {
        Ok(sd) => sd,
        Err(status) => return status,
    };
    const TOKEN_DUPLICATE: u32 = 0x0002;
    let (source, granted) = match referenced_token(existing_handle, TOKEN_DUPLICATE) {
        Ok(found) => found,
        Err(status) => return status,
    };
    match source.token().duplicate_level(new_type, requested) {
        Err(_) => STATUS_BAD_IMPERSONATION_LEVEL,
        Ok(level) => match source.duplicate(new_type, level, effective_only != 0) {
            None => STATUS_INSUFFICIENT_RESOURCES,
            Some(held) => {
                if let Some(ref sd_bytes) = sd
                    // SAFETY: `held` owns a live `TOKEN_TYPE` object.
                    && !unsafe { crate::ob::security::set(held.as_ptr().cast(), sd_bytes) }
                {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                let access = if desired_access == 0 {
                    granted
                } else {
                    desired_access
                };
                // SAFETY: per the contract; `held` keeps the new token alive.
                unsafe { open_created(held.as_ptr(), access, attributes, new_handle) }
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
///
/// # Safety
/// `buffer` is writable for `length` bytes; `return_length` is
/// writable.
pub unsafe extern "C" fn NtQueryInformationToken(
    token_handle: Handle,
    class: u32,
    buffer: *mut u8,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_QUERY_SOURCE: u32 = 0x0010;
    let mode = crate::svc::capture::mode();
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
        // SAFETY: per the contract.
        let r = unsafe { crate::svc::capture::write(return_length, sid.len() as u32, mode) };
        if let Err(status) = r {
            return status;
        }
        if sid.len() > length as usize {
            return STATUS_BUFFER_TOO_SMALL;
        }
        // SAFETY: per the contract.
        return match unsafe { crate::svc::capture::copy_to_caller(buffer, &sid, mode) } {
            Ok(()) => STATUS_SUCCESS,
            Err(status) => status,
        };
    }
    let snap = source.snapshot();
    match token_information_buffer(&snap, class, buffer as u64) {
        Err(nk_se::information::QueryError::NotFound) => STATUS_NOT_FOUND,
        Err(nk_se::information::QueryError::InvalidInfoClass) => STATUS_INVALID_INFO_CLASS,
        Ok(answer) => {
            // SAFETY: per the contract.
            let r = unsafe { crate::svc::capture::write(return_length, answer.len() as u32, mode) };
            if let Err(status) = r {
                return status;
            }
            if answer.len() > length as usize {
                STATUS_BUFFER_TOO_SMALL
            } else {
                // SAFETY: per the contract.
                match unsafe { crate::svc::capture::copy_to_caller(buffer, &answer, mode) } {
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
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQuerySecurityAttributesToken(
    token_handle: Handle,
    attributes: *const c_void,
    number_of_attributes: u32,
    buffer: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    let mode = crate::svc::capture::mode();
    if let Err(st) = referenced_token(token_handle, TOKEN_QUERY) {
        return st;
    }
    if attributes.is_null() && number_of_attributes == 0 {
        const EMPTY_LEN: u32 = 16;
        if !return_length.is_null() {
            // SAFETY: per the contract; `capture::write` probes user pointers.
            if let Err(st) = unsafe { crate::svc::capture::write(return_length, EMPTY_LEN, mode) } {
                return st;
            }
        }
        if length < EMPTY_LEN {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let mut out = [0u8; EMPTY_LEN as usize];
        out[0..2].copy_from_slice(&1u16.to_le_bytes()); // Version = 1
        // SAFETY: per the contract; `capture::copy_to_caller` probes user pointers.
        return match unsafe { crate::svc::capture::copy_to_caller(buffer.cast::<u8>(), &out, mode) }
        {
            Ok(()) => STATUS_SUCCESS,
            Err(st) => st,
        };
    }
    if !return_length.is_null() {
        // SAFETY: per the contract; `capture::write` probes user pointers.
        if let Err(st) = unsafe { crate::svc::capture::write(return_length, 0u32, mode) } {
            return st;
        }
    }
    STATUS_NOT_FOUND
}

/// `NtOpenProcessToken`: open the primary token of `process_handle`.
///
/// # Safety
/// `token_handle` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenProcessToken(
    process_handle: Handle,
    desired_access: u32,
    token_handle: *mut Handle,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { NtOpenProcessTokenEx(process_handle, desired_access, 0, token_handle) }
}

/// `NtOpenThreadToken`: open the impersonation token of `thread_handle`.
///
/// # Safety
/// `token_handle` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenThreadToken(
    thread_handle: Handle,
    desired_access: u32,
    open_as_self: u8,
    token_handle: *mut Handle,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        super::impersonate::NtOpenThreadTokenEx(
            thread_handle,
            desired_access,
            open_as_self,
            0,
            token_handle,
        )
    }
}

/// `NtAdjustPrivilegesToken`: enable or disable privileges held by `token_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAdjustPrivilegesToken(
    token_handle: Handle,
    disable_all_privileges: u8,
    new_state: *const c_void,
    buffer_length: u32,
    previous_state: *mut c_void,
    return_length: *mut u32,
) -> NTSTATUS {
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_QUERY: u32 = 0x0008;
    const STATUS_NOT_ALL_ASSIGNED: NTSTATUS = 0x0000_0106;
    const MAX_PRIVS: usize = 64;

    let mode = crate::svc::capture::mode();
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
        // SAFETY: per the contract.
        let count = match unsafe { crate::svc::capture::read(new_state.cast::<u32>(), mode) } {
            Ok(c) => c as usize,
            Err(st) => return st,
        };
        if count > MAX_PRIVS {
            return STATUS_INVALID_PARAMETER;
        }
        let entries_ptr = new_state
            .cast::<u8>()
            .wrapping_add(4)
            .cast::<nk_ntabi::se::LUID_AND_ATTRIBUTES>();
        for i in 0..count {
            // SAFETY: per the contract; `capture::read` probes user addresses.
            let la = match unsafe { crate::svc::capture::read(entries_ptr.add(i), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            let luid = u64::from(la.Luid.LowPart) | (u64::from(la.Luid.HighPart as u32) << 32);
            reqs.push((luid, la.Attributes));
        }
    }

    let (prev, all_assigned) = source.adjust_privileges(disable_all_privileges != 0, &reqs);

    let needed =
        (4 + prev.len() * core::mem::size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>()) as u32;
    if !return_length.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(return_length, needed, mode) } {
            return st;
        }
    }
    if !previous_state.is_null() {
        if buffer_length < needed {
            return STATUS_BUFFER_TOO_SMALL;
        }
        // SAFETY: per the contract.
        if let Err(st) = unsafe {
            crate::svc::capture::write(previous_state.cast::<u32>(), prev.len() as u32, mode)
        } {
            return st;
        }
        let out_ptr = previous_state
            .cast::<u8>()
            .wrapping_add(4)
            .cast::<nk_ntabi::se::LUID_AND_ATTRIBUTES>();
        for (i, &(luid, attrs)) in prev.iter().enumerate() {
            let la = nk_ntabi::se::LUID_AND_ATTRIBUTES {
                Luid: nk_ntabi::se::LUID {
                    LowPart: luid as u32,
                    HighPart: (luid >> 32) as i32,
                },
                Attributes: attrs,
            };
            // SAFETY: per the contract.
            if let Err(st) = unsafe { crate::svc::capture::write(out_ptr.add(i), la, mode) } {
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
///
/// # Safety
/// `token_information` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationToken(
    token_handle: Handle,
    token_information_class: u32,
    token_information: *const u8,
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
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;

    let mode = crate::svc::capture::mode();
    let (source, granted) = match referenced_token(token_handle, 0) {
        Ok(s) => s,
        Err(st) => return st,
    };
    match token_information_class {
        TOKEN_SESSION_ID => {
            if crate::svc::capture::is_user(mode) {
                if (granted & TOKEN_ADJUST_SESSIONID) == 0 {
                    return STATUS_ACCESS_DENIED;
                }
                let ok = super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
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
            // SAFETY: per the contract.
            let sid =
                match unsafe { crate::svc::capture::read(token_information.cast::<u32>(), mode) } {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            source.set_session_id(sid);
            STATUS_SUCCESS
        }
        TOKEN_MANDATORY_POLICY => {
            if crate::svc::capture::is_user(mode) && (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                return STATUS_ACCESS_DENIED;
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let policy =
                match unsafe { crate::svc::capture::read(token_information.cast::<u32>(), mode) } {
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
            if crate::svc::capture::is_user(mode) && (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                return STATUS_ACCESS_DENIED;
            }
            // Enabling or modifying UIAccess from user mode requires `SeTcbPrivilege` (SEC-1).
            if crate::svc::capture::is_user(mode)
                && super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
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
            // SAFETY: per the contract.
            let val =
                match unsafe { crate::svc::capture::read(token_information.cast::<u32>(), mode) } {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            source.set_ui_access(u32::from(val != 0));
            STATUS_SUCCESS
        }
        TOKEN_VIRTUALIZATION_ENABLED => {
            if crate::svc::capture::is_user(mode) && (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                return STATUS_ACCESS_DENIED;
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val =
                match unsafe { crate::svc::capture::read(token_information.cast::<u32>(), mode) } {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            source.set_virtualization_enabled(u32::from(val != 0));
            STATUS_SUCCESS
        }
        TOKEN_ORIGIN => {
            if crate::svc::capture::is_user(mode) {
                if (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                    return STATUS_ACCESS_DENIED;
                }
                let ok = super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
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
            // SAFETY: per the contract.
            let origin =
                match unsafe { crate::svc::capture::read(token_information.cast::<u64>(), mode) } {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            source.set_origin(origin);
            STATUS_SUCCESS
        }
        TOKEN_VIRTUALIZATION_ALLOWED => {
            if crate::svc::capture::is_user(mode) {
                if (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                    return STATUS_ACCESS_DENIED;
                }
                if super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
                {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val =
                match unsafe { crate::svc::capture::read(token_information.cast::<u32>(), mode) } {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            source.set_virtualization_allowed(u32::from(val != 0));
            STATUS_SUCCESS
        }
        TOKEN_INTEGRITY_LEVEL => {
            if crate::svc::capture::is_user(mode) && (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                return STATUS_ACCESS_DENIED;
            }
            if token_information_length < 16 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // `TOKEN_MANDATORY_LABEL`: `{ Label: SID_AND_ATTRIBUTES { Sid: PSID (8B), Attributes: u32 (4B), pad (4B) } }`.
            // SAFETY: per the contract.
            let sid_raw =
                match unsafe { crate::svc::capture::read(token_information.cast::<usize>(), mode) }
                {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            let sid_ptr = core::ptr::with_exposed_provenance::<u8>(sid_raw);
            if sid_ptr.is_null() {
                return STATUS_INVALID_SID;
            }
            // SAFETY: per the contract.
            let sid = match unsafe { capture_sid_bytes(sid_ptr, mode) } {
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
            let allow_raise = !crate::svc::capture::is_user(mode)
                || super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_RELABEL_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) != 0
                || super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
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
            if crate::svc::capture::is_user(mode) && (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                return STATUS_ACCESS_DENIED;
            }
            if token_information_length < size_of::<usize>() as u32 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let sid_raw =
                match unsafe { crate::svc::capture::read(token_information.cast::<usize>(), mode) }
                {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            let sid_ptr = core::ptr::with_exposed_provenance::<u8>(sid_raw);
            if sid_ptr.is_null() {
                return STATUS_INVALID_OWNER;
            }
            // SAFETY: per the contract.
            let sid = match unsafe { capture_sid_bytes(sid_ptr, mode) } {
                Ok(s) => s,
                Err(st) => return st,
            };
            let snap = source.snapshot();
            if crate::svc::capture::is_user(mode)
                && !snap.may_own(&sid)
                && super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_RESTORE_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
                && super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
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
            if crate::svc::capture::is_user(mode) && (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                return STATUS_ACCESS_DENIED;
            }
            if token_information_length < size_of::<usize>() as u32 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let sid_raw =
                match unsafe { crate::svc::capture::read(token_information.cast::<usize>(), mode) }
                {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            let sid_ptr = core::ptr::with_exposed_provenance::<u8>(sid_raw);
            if sid_ptr.is_null() {
                return STATUS_INVALID_PRIMARY_GROUP;
            }
            // SAFETY: per the contract.
            let sid = match unsafe { capture_sid_bytes(sid_ptr, mode) } {
                Ok(s) => s,
                Err(st) => return st,
            };
            source.set_primary_group(sid);
            STATUS_SUCCESS
        }
        TOKEN_DEFAULT_DACL => {
            if crate::svc::capture::is_user(mode) && (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                return STATUS_ACCESS_DENIED;
            }
            if token_information_length < size_of::<usize>() as u32 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let acl_raw =
                match unsafe { crate::svc::capture::read(token_information.cast::<usize>(), mode) }
                {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            let acl_ptr = core::ptr::with_exposed_provenance::<u8>(acl_raw);
            let dacl = if acl_ptr.is_null() {
                None
            } else {
                // SAFETY: per the contract.
                match unsafe { capture_acl_bytes(acl_ptr, mode) } {
                    Ok(a) => Some(a),
                    Err(st) => return st,
                }
            };
            source.set_default_dacl(dacl);
            STATUS_SUCCESS
        }
        TOKEN_SESSION_REFERENCE => {
            if crate::svc::capture::is_user(mode) {
                if (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                    return STATUS_ACCESS_DENIED;
                }
                if super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
                {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if token_information_length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let res = unsafe { crate::svc::capture::read(token_information.cast::<u32>(), mode) };
            if let Err(st) = res {
                return st;
            }
            STATUS_SUCCESS
        }
        TOKEN_LINKED_TOKEN => {
            if crate::svc::capture::is_user(mode) {
                if (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                    return STATUS_ACCESS_DENIED;
                }
                if super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_CREATE_TOKEN_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
                    && super::access::SeSinglePrivilegeCheck(
                        nk_ntabi::se::LUID {
                            LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                            HighPart: 0,
                        },
                        mode,
                    ) == 0
                {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if token_information_length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let res = unsafe { crate::svc::capture::read(token_information.cast::<u64>(), mode) };
            if let Err(st) = res {
                return st;
            }
            STATUS_SUCCESS
        }
        TOKEN_AUDIT_POLICY => {
            // Windows requires `SeTcbPrivilege` to set `TokenAuditPolicy`
            // (and permits `token_information_length == 0` to clear policy).
            if crate::svc::capture::is_user(mode) {
                if (granted & TOKEN_ADJUST_DEFAULT) == 0 {
                    return STATUS_ACCESS_DENIED;
                }
                if super::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
                {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if token_information_length > 0
                && let Err(st) = crate::svc::capture::probe_read(
                    token_information.addr(),
                    token_information_length as usize,
                    1,
                    mode,
                )
            {
                return st;
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtCompareTokens`: compare two tokens for security equivalence (user SID,
/// token type, session, and group/privilege sets).
///
/// # Safety
/// `equal` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCompareTokens(
    first_token_handle: Handle,
    second_token_handle: Handle,
    equal: *mut u8,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    let mode = crate::svc::capture::mode();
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
    // SAFETY: per the contract.
    match unsafe { crate::svc::capture::write(equal, u8::from(same), mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtPrivilegeCheck`: check whether `client_token` holds the privileges
/// requested in `required_privileges` and write `1`/`0` to `*result`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtPrivilegeCheck(
    client_token: Handle,
    required_privileges: *mut nk_ntabi::se::PRIVILEGE_SET,
    result: *mut u8,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    let mode = crate::svc::capture::mode();
    if required_privileges.is_null() || result.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (tok_ref, _) = match referenced_token(client_token, TOKEN_QUERY) {
        Ok(s) => s,
        Err(st) => return st,
    };
    // SAFETY: per the contract; read `PrivilegeCount` and `Control` header words.
    let (priv_count, control) = unsafe {
        let cnt =
            match crate::svc::capture::read(&raw const (*required_privileges).PrivilegeCount, mode)
            {
                Ok(v) => v,
                Err(st) => return st,
            };
        let ctl = match crate::svc::capture::read(&raw const (*required_privileges).Control, mode) {
            Ok(v) => v,
            Err(st) => return st,
        };
        (cnt, ctl)
    };
    let count = (priv_count as usize).min(64);
    let any_mode = (control & 1) == 0; // PRIVILEGE_SET_ALL_NECESSARY = 1
    let mut matched = 0usize;
    for i in 0..count {
        // SAFETY: computing the address of `Privilege[i]` without dereferencing.
        let entry_ptr = unsafe {
            (&raw const (*required_privileges).Privilege)
                .cast::<nk_ntabi::se::LUID_AND_ATTRIBUTES>()
                .wrapping_add(i)
        };
        // SAFETY: per the contract.
        let mut entry = match unsafe { crate::svc::capture::read(entry_ptr, mode) } {
            Ok(e) => e,
            Err(st) => return st,
        };
        let luid = (u64::from(entry.Luid.HighPart as u32) << 32) | u64::from(entry.Luid.LowPart);
        let has = tok_ref.privilege_enabled(luid);
        if has {
            matched += 1;
            entry.Attributes |= 0x8000_0000; // SE_PRIVILEGE_USED_FOR_ACCESS
            // SAFETY: per the contract.
            let _ = unsafe { crate::svc::capture::write(entry_ptr.cast_mut(), entry, mode) };
        }
    }
    let ok = if count == 0 {
        true
    } else if any_mode {
        matched > 0
    } else {
        matched == count
    };
    // SAFETY: per the contract.
    match unsafe { crate::svc::capture::write(result, u8::from(ok), mode) } {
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
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtFilterToken(
    existing_token_handle: Handle,
    flags: u32,
    sids_to_disable: *mut c_void,
    privileges_to_delete: *mut c_void,
    restricted_sids: *mut c_void,
    new_token_handle: *mut Handle,
) -> NTSTATUS {
    const TOKEN_DUPLICATE: u32 = 0x0002;
    if new_token_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = crate::svc::capture::mode();
    let (tok_ref, granted) = match referenced_token(existing_token_handle, TOKEN_DUPLICATE) {
        Ok(s) => s,
        Err(st) => return st,
    };
    if crate::svc::capture::is_user(mode) && (granted & TOKEN_DUPLICATE) == 0 {
        return STATUS_ACCESS_DENIED;
    }
    // Delegate to the unified `token::filter_token_core` (ARCH-2, SEC-3).
    // SAFETY: optional list pointers satisfy `mode`.
    let new_body = match unsafe {
        token::filter_token_core(
            &tok_ref,
            flags,
            sids_to_disable,
            privileges_to_delete,
            restricted_sids,
            mode,
        )
    } {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: `new_body` owns a newly created referenced token object.
    unsafe { open_created(new_body.as_ptr(), granted, 0, new_token_handle) }
}

/// Capture a binary Windows SID from caller memory via canonical `se::capture_sid`.
///
/// # Safety
/// `sid_ptr` satisfies `mode`.
unsafe fn capture_sid_bytes(sid_ptr: *const u8, mode: i8) -> Result<alloc::vec::Vec<u8>, NTSTATUS> {
    // SAFETY: per the contract.
    unsafe { super::capture_sid(sid_ptr, mode) }
}

/// Capture an `ACL` from caller memory via canonical `se::capture_acl`.
///
/// # Safety
/// `acl_ptr` satisfies `mode`.
unsafe fn capture_acl_bytes(acl_ptr: *const u8, mode: i8) -> Result<alloc::vec::Vec<u8>, NTSTATUS> {
    // SAFETY: per the contract.
    unsafe { super::capture_acl(acl_ptr, mode) }
}

/// `NtCreateToken`: create a new primary or impersonation access token
/// (`lsasrv.dll`, `samsrv.dll`, `winlogon.exe`). Requires `SeCreateTokenPrivilege`
/// for user-mode callers.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateToken(
    token_handle: *mut Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    token_type: u32,
    authentication_id: *const nk_ntabi::se::LUID,
    expiration_time: *const i64,
    user: *const c_void,
    groups: *const c_void,
    privileges: *const c_void,
    owner: *const c_void,
    primary_group: *const c_void,
    default_dacl: *const c_void,
    _source: *const c_void,
) -> NTSTATUS {
    // SAFETY: delegates to `NtCreateTokenEx` with no extra attributes.
    unsafe {
        NtCreateTokenEx(
            token_handle,
            desired_access,
            object_attributes,
            token_type,
            authentication_id,
            expiration_time,
            user,
            groups,
            privileges,
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            owner,
            primary_group,
            default_dacl,
            _source,
        )
    }
}

/// `NtCreateTokenEx`: extended token creation (`lsasrv.dll`). Requires
/// `SeCreateTokenPrivilege` for user-mode callers.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateTokenEx(
    token_handle: *mut Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    token_type: u32,
    authentication_id: *const nk_ntabi::se::LUID,
    expiration_time: *const i64,
    user: *const c_void,
    groups: *const c_void,
    privileges: *const c_void,
    _user_attributes: *const c_void,
    _device_attributes: *const c_void,
    _device_groups: *const c_void,
    _mandatory_policy: *const c_void,
    owner: *const c_void,
    primary_group: *const c_void,
    default_dacl: *const c_void,
    _source: *const c_void,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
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
            nk_ntabi::se::LUID {
                LowPart: nk_se::token::SE_CREATE_TOKEN_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        ) == 0
    {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    let ttype = match token_type {
        1 => nk_se::token::TokenType::Primary,
        2 => nk_se::token::TokenType::Impersonation,
        _ => return STATUS_INVALID_PARAMETER_4,
    };
    let mut oa_attrs = 0u32;
    let mut imp_level = nk_se::token::SECURITY_IMPERSONATION;
    let mut sd_ptr = core::ptr::null_mut();
    if !object_attributes.is_null() {
        // SAFETY: single fault-protected capture of `OBJECT_ATTRIBUTES`, QoS, and SD pointer.
        match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => {
                oa_attrs = oa.attributes;
                sd_ptr = oa.security_descriptor;
                if let Some(qos) = oa.qos {
                    imp_level = qos.ImpersonationLevel;
                }
            }
            Ok(None) => {}
            Err(st) => return st,
        }
    }
    let captured_sd = if sd_ptr.is_null() {
        None
    } else {
        // SAFETY: `sd_ptr` satisfies `mode`; fault-protected for `UserMode`.
        match unsafe { crate::se::capture_sd(sd_ptr, mode) } {
            Ok(c) => Some(c),
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    let auth_luid = match unsafe { crate::svc::capture::read(authentication_id, mode) } {
        Ok(l) => (u64::from(l.HighPart as u32) << 32) | u64::from(l.LowPart),
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let exp = match unsafe { crate::svc::capture::read(expiration_time, mode) } {
        Ok(e) => e,
        Err(st) => return st,
    };

    // Capture `TOKEN_USER`: `SID_AND_ATTRIBUTES { Sid: *mut c_void, Attributes: u32 }`.
    // SAFETY: per the contract.
    let user_sid_ptr = match unsafe { crate::svc::capture::read(user.cast::<usize>(), mode) } {
        Ok(p) => core::ptr::with_exposed_provenance::<u8>(p),
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let user_attrs = match unsafe {
        crate::svc::capture::read(user.cast::<u8>().wrapping_add(8).cast::<u32>(), mode)
    } {
        Ok(a) => a,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let user_sid = match unsafe { capture_sid_bytes(user_sid_ptr, mode) } {
        Ok(s) => s,
        Err(st) => return st,
    };

    // Capture `TOKEN_GROUPS`.
    // SAFETY: per the contract.
    let grp_count = match unsafe { crate::svc::capture::read(groups.cast::<u32>(), mode) } {
        Ok(c) if c <= 1024 => c as usize,
        Ok(_) => return STATUS_INVALID_PARAMETER,
        Err(st) => return st,
    };
    let mut cap_groups = alloc::vec::Vec::new();
    for i in 0..grp_count {
        let ep = groups.cast::<u8>().wrapping_add(8 + i * 16);
        // SAFETY: per the contract.
        let sptr = match unsafe { crate::svc::capture::read(ep.cast::<usize>(), mode) } {
            Ok(p) => core::ptr::with_exposed_provenance::<u8>(p),
            Err(st) => return st,
        };
        // SAFETY: per the contract.
        let attrs =
            match unsafe { crate::svc::capture::read(ep.wrapping_add(8).cast::<u32>(), mode) } {
                Ok(a) => a,
                Err(st) => return st,
            };
        // SAFETY: per the contract.
        let sid = match unsafe { capture_sid_bytes(sptr, mode) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        cap_groups.push(nk_se::token::SidAndAttributes {
            sid,
            attributes: attrs,
        });
    }

    // Capture `TOKEN_PRIVILEGES`.
    // SAFETY: per the contract.
    let priv_count = match unsafe { crate::svc::capture::read(privileges.cast::<u32>(), mode) } {
        Ok(c) if c <= 1024 => c as usize,
        Ok(_) => return STATUS_INVALID_PARAMETER,
        Err(st) => return st,
    };
    let mut cap_privs = alloc::vec::Vec::new();
    for i in 0..priv_count {
        let ep = privileges.cast::<u8>().wrapping_add(4 + i * 12);
        // SAFETY: per the contract.
        let luid = match unsafe { crate::svc::capture::read(ep.cast::<u64>(), mode) } {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: per the contract.
        let attrs =
            match unsafe { crate::svc::capture::read(ep.wrapping_add(8).cast::<u32>(), mode) } {
                Ok(a) => a,
                Err(st) => return st,
            };
        cap_privs.push(nk_se::token::Privilege {
            luid,
            attributes: attrs,
        });
    }

    // Capture `TOKEN_PRIMARY_GROUP` (`PSID` at offset 0).
    // SAFETY: per the contract.
    let pg_ptr = match unsafe { crate::svc::capture::read(primary_group.cast::<usize>(), mode) } {
        Ok(p) => core::ptr::with_exposed_provenance::<u8>(p),
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let pg_sid = match unsafe { capture_sid_bytes(pg_ptr, mode) } {
        Ok(s) => s,
        Err(st) => return st,
    };

    // Capture optional `TOKEN_OWNER` (`PSID` at offset 0; defaults to user SID).
    let owner_sid = if owner.is_null() {
        user_sid.clone()
    } else {
        // SAFETY: per the contract.
        let op = match unsafe { crate::svc::capture::read(owner.cast::<usize>(), mode) } {
            Ok(p) => core::ptr::with_exposed_provenance::<u8>(p),
            Err(st) => return st,
        };
        if op.is_null() {
            user_sid.clone()
        } else {
            // SAFETY: per the contract.
            match unsafe { capture_sid_bytes(op, mode) } {
                Ok(s) => s,
                Err(st) => return st,
            }
        }
    };

    // Capture optional `TOKEN_DEFAULT_DACL` (`PACL` at offset 0).
    let dacl = if default_dacl.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        let dp = match unsafe { crate::svc::capture::read(default_dacl.cast::<usize>(), mode) } {
            Ok(p) => core::ptr::with_exposed_provenance::<u8>(p),
            Err(st) => return st,
        };
        if dp.is_null() {
            None
        } else {
            // SAFETY: per the contract.
            match unsafe { capture_acl_bytes(dp, mode) } {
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
    let explicit_parts = captured_sd.as_ref().map(crate::se::Copies::parts);
    // SAFETY: `TOKEN_TYPE.generic_mapping()` is a static `GENERIC_MAPPING`.
    let mapping = unsafe { crate::se::access::mapping_of(object::TOKEN_TYPE.generic_mapping()) };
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
        // SAFETY: `new_body` owns a freshly created referenced `TOKEN_TYPE` object.
        && !unsafe { crate::ob::security::set(new_body.as_ptr().cast(), sd_bytes) }
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let grant = if desired_access == 0 {
        0x000F_01FF // TOKEN_ALL_ACCESS
    } else {
        desired_access
    };
    // SAFETY: `new_body` owns a freshly created referenced token object.
    unsafe { open_created(new_body.as_ptr(), grant, oa_attrs, token_handle) }
}

/// `NtCreateLowBoxToken`: create a LowBox / AppContainer duplicate of
/// `existing_token_handle` (`wininit.exe`, `winlogon.exe`, `svchost.exe`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateLowBoxToken(
    token_handle: *mut Handle,
    existing_token_handle: Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    package_sid: *const c_void,
    _capability_count: u32,
    _capabilities: *const c_void,
    _handle_count: u32,
    _handles: *const Handle,
) -> NTSTATUS {
    const TOKEN_DUPLICATE: u32 = 0x0002;
    let mode = crate::svc::capture::mode();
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
    let (oa_attrs, sd_ptr) = if object_attributes.is_null() {
        (0, core::ptr::null_mut())
    } else {
        // SAFETY: per the contract.
        match unsafe { crate::svc::capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => (oa.attributes, oa.security_descriptor),
            Ok(None) => (0, core::ptr::null_mut()),
            Err(st) => return st,
        }
    };
    // SAFETY: `sd_ptr` satisfies `mode`; `TOKEN_TYPE.generic_mapping()` is static.
    let sd = match unsafe {
        crate::se::assign_created_sd(sd_ptr, false, object::TOKEN_TYPE.generic_mapping(), mode)
    } {
        Ok(sd) => sd,
        Err(st) => return st,
    };
    let mut copy = tok_ref.snapshot();
    let parent_id = copy.token_id;
    let orig = tok_ref.origin();
    copy.token_id = token::allocate_luid();
    copy.modified_id = token::allocate_luid();
    if !package_sid.is_null() {
        // SAFETY: per the contract.
        let pkg = match unsafe { capture_sid_bytes(package_sid.cast(), mode) } {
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
        // SAFETY: `new_body` owns a freshly allocated `TOKEN_TYPE` object.
        && !unsafe { crate::ob::security::set(new_body.as_ptr().cast(), sd_bytes) }
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    new_body.set_parent(parent_id, orig);
    let grant = if desired_access == 0 {
        granted
    } else {
        object::TOKEN_TYPE.resolve_access(desired_access)
    };
    // SAFETY: `new_body` owns a newly created referenced token object.
    unsafe { open_created(new_body.as_ptr(), grant, oa_attrs, token_handle) }
}

/// `NtAdjustGroupsToken`: enable/disable non-mandatory groups in `token_handle`
/// (`svchost.exe`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAdjustGroupsToken(
    token_handle: Handle,
    reset_to_default: u8,
    new_state: *const c_void,
    buffer_length: u32,
    previous_state: *mut c_void,
    return_length: *mut u32,
) -> NTSTATUS {
    const TOKEN_ADJUST_GROUPS: u32 = 0x0040;
    const TOKEN_QUERY: u32 = 0x0008;
    const STATUS_NOT_ALL_ASSIGNED: NTSTATUS = 0x0000_0106;
    const MAX_GROUPS: usize = 1024;

    let mode = crate::svc::capture::mode();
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
        // SAFETY: fault-protected read of `TOKEN_GROUPS.GroupCount`.
        let count = match unsafe { crate::svc::capture::read(new_state.cast::<u32>(), mode) } {
            Ok(c) if (c as usize) <= MAX_GROUPS => c as usize,
            Ok(_) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        for i in 0..count {
            let entry_ptr = new_state.cast::<u8>().wrapping_add(8 + i * 16);
            // SAFETY: fault-protected read of `SID_AND_ATTRIBUTES`.
            let sid_ptr =
                match unsafe { crate::svc::capture::read(entry_ptr.cast::<usize>(), mode) } {
                    Ok(p) => core::ptr::with_exposed_provenance::<u8>(p),
                    Err(st) => return st,
                };
            // SAFETY: fault-protected read of `SID_AND_ATTRIBUTES.Attributes`.
            let attrs = match unsafe {
                crate::svc::capture::read(entry_ptr.wrapping_add(8).cast::<u32>(), mode)
            } {
                Ok(a) => a,
                Err(st) => return st,
            };
            // SAFETY: fault-protected SID capture.
            let sid = match unsafe { capture_sid_bytes(sid_ptr, mode) } {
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
                if !return_length.is_null() {
                    // SAFETY: per the contract.
                    let r = unsafe { crate::svc::capture::write(return_length, needed, mode) };
                    if let Err(st) = r {
                        return st;
                    }
                }
                return STATUS_BUFFER_TOO_SMALL;
            }
            token::AdjustGroupsOutcome::Error(st) => return st,
        };

    let header_bytes = 8 + prev.len() * 16;
    if !return_length.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(return_length, needed, mode) } {
            return st;
        }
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
        // SAFETY: per the contract; `copy_to_caller` probes user pointers.
        let copy_res =
            unsafe { crate::svc::capture::copy_to_caller(previous_state.cast(), &out, mode) };
        if let Err(st) = copy_res {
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
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtGetCachedSigningLevel(
    file: Handle,
    _flags: *mut u32,
    _signing_level: *mut u8,
    _thumbprint: *mut u8,
    _thumbprint_size: *mut u32,
    _thumbprint_algorithm: *mut u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let hmode = if crate::svc::capture::is_user(mode) {
        nk_ob::handles::Mode::User
    } else {
        nk_ob::handles::Mode::Kernel
    };
    if let Err(st) = handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(file, 0, hmode) {
        return st;
    }
    STATUS_NOT_SUPPORTED
}

/// `NtSetCachedSigningLevel`: NK does not maintain a code-integrity signing
/// level cache; report `STATUS_NOT_SUPPORTED` per contract.
pub extern "C" fn NtSetCachedSigningLevel(
    _flags: u32,
    _input_signing_level: u8,
    _source_files: *mut Handle,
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
