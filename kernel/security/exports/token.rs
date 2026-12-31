//! WDK driver DDI exports extracted from `kernel/security/token.rs`.

#![allow(non_snake_case)]

use super::super::token::*;
use crate::kcore::mutex::{enter_critical_region, leave_critical_region};
use crate::lib::security::information::{Information, QueryError, token_information};
use crate::lib::security::token::TokenType;
use crate::memory::pool;
use crate::process::process;
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::GENERIC_MAPPING;
use nk_ntabi::se::{
    ACCESS_STATE, AUX_ACCESS_DATA, SECURITY_SUBJECT_CONTEXT, TOKEN_ACCESS_INFORMATION,
};
use nk_ntabi::status::*;

/// # Safety
/// `existing_token` is a live referenced token object (or pseudo-token, which is
/// rejected with `STATUS_INVALID_PARAMETER`); `new_token` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeFilterToken(
    existing_token: *mut DriverToken,
    flags: u32,
    sids_to_disable: *const c_void,
    privileges_to_delete: *const c_void,
    restricted_sids: *const c_void,
    new_token: *mut *mut TokenBody,
) -> NTSTATUS {
    if existing_token.is_null() || new_token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; classify before forming `&TokenBody`.
    let Some(TokenKind::Real(existing)) = (unsafe { DriverToken::classify(existing_token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if (flags & !FILTER_VALID_FLAGS) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract guarantees non-null `TOKEN_GROUPS`/`TOKEN_PRIVILEGES` pointers start with a readable `u32` count.
    let read_u32 = |p: *const c_void| unsafe { p.cast::<u32>().read_unaligned() };
    let read_kernel_groups = |raw: *const c_void,
                              skip_null: bool|
     -> Result<alloc::vec::Vec<crate::lib::security::Sid>, NTSTATUS> {
        if raw.is_null() {
            return Ok(alloc::vec::Vec::new());
        }
        let count = read_u32(raw) as usize;
        if count > 1024 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut out = crate::rt::try_vec_with_capacity(count)?;
        let entries_base = raw
            .cast::<u8>()
            .wrapping_add(8)
            .cast::<nk_ntabi::se::SID_AND_ATTRIBUTES>();
        for i in 0..count {
            let entry_ptr = entries_base.wrapping_add(i);
            // SAFETY: `raw` holds `count` `SID_AND_ATTRIBUTES` entries per kernel DDI contract.
            let entry = unsafe { entry_ptr.read_unaligned() };
            let sid_ptr = entry.Sid;
            if sid_ptr.is_null() {
                if skip_null {
                    continue;
                }
                return Err(STATUS_INVALID_SID);
            }
            // SAFETY: kernel DDI contract guarantees non-null `entry.Sid` is a readable kernel SID.
            let Some((buf, len)) = (unsafe { super::super::sid::copy(sid_ptr.cast()) }) else {
                return Err(STATUS_INVALID_SID);
            };
            let mut v = crate::rt::try_vec_with_capacity(len)?;
            v.extend_from_slice(&buf[..len]);
            let sid = crate::lib::security::Sid::from_vec(v).ok_or(STATUS_INVALID_SID)?;
            out.push(sid);
        }
        Ok(out)
    };
    let restricted_list = match read_kernel_groups(restricted_sids, false) {
        Ok(v) => v,
        Err(st) => return st,
    };
    if (flags & FILTER_WRITE_RESTRICTED) != 0 && restricted_list.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let disable_list = match read_kernel_groups(sids_to_disable, true) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let mut delete_privs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    if !privileges_to_delete.is_null() {
        let count = read_u32(privileges_to_delete) as usize;
        if count > 1024 {
            return STATUS_INVALID_PARAMETER;
        }
        if delete_privs.try_reserve(count).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let entries_base = privileges_to_delete
            .cast::<u8>()
            .wrapping_add(4)
            .cast::<nk_ntabi::se::LUID_AND_ATTRIBUTES>();
        for i in 0..count {
            let entry_ptr = entries_base.wrapping_add(i);
            // SAFETY: `privileges_to_delete` holds `count` `LUID_AND_ATTRIBUTES` entries per contract.
            let entry = unsafe { entry_ptr.read_unaligned() };
            let luid = u64::from(entry.Luid.LowPart)
                | (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32);
            delete_privs.push(luid);
        }
    }
    let body = match existing.filter(flags, &disable_list, &delete_privs, &restricted_list) {
        Ok(b) => b,
        Err(st) => return st.as_raw(),
    };
    // SAFETY: per the contract; `into_typed_raw` transfers one caller reference.
    unsafe { new_token.write(body.into_typed_raw()) };
    STATUS_SUCCESS
}

/// `SeTokenFromAccessInformation`: materialize an access-checkable pseudo-token
/// inside a caller-provided buffer from `TOKEN_ACCESS_INFORMATION`.
///
/// # Safety
/// `access_info` points to a readable `TOKEN_ACCESS_INFORMATION`; `token_buf`
/// is null or writable for `token_buf_size` bytes; `required_size` is null or
/// writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeTokenFromAccessInformation(
    access_info: *const TOKEN_ACCESS_INFORMATION,
    token_buf: *mut DriverToken,
    token_buf_size: u32,
    required_size: *mut u32,
) -> NTSTATUS {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "AccessInfoToken is a fixed-size internal struct well under u32::MAX"
    )]
    const ACCESS_INFO_TOKEN_SIZE: u32 = size_of::<AccessInfoToken>() as u32;
    let needed = ACCESS_INFO_TOKEN_SIZE;
    if !required_size.is_null() {
        // SAFETY: per the contract.
        unsafe { required_size.write_unaligned(needed) };
    }
    if token_buf.is_null() || token_buf_size < needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if access_info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `access_info` points to a readable `TOKEN_ACCESS_INFORMATION`.
    let info = unsafe { access_info.read_unaligned() };
    // SAFETY: `token_buf` has at least `size_of::<AccessInfoToken>()` writable bytes.
    unsafe {
        token_buf
            .cast::<AccessInfoToken>()
            .write_unaligned(AccessInfoToken {
                magic: MAGIC_ACCESS_INFO,
                info,
            });
    }
    STATUS_SUCCESS
}

/// [`SeCaptureSubjectContextEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secapturesubjectcontextex):
/// capture the subject context of explicit `thread` (optional) and `process`.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`; `process` is null or a live `EPROCESS`;
/// `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeCaptureSubjectContextEx(
    thread: *mut crate::kcore::thread::Thread,
    process: *mut process::Process,
    context: *mut SECURITY_SUBJECT_CONTEXT,
) {
    // SAFETY: per the contract, `thread` is null or a live `Thread`.
    let th = (!thread.is_null()).then(|| unsafe { &*thread });
    // SAFETY: per the contract, `process` is null or a live `Process`.
    let pr = (!process.is_null()).then(|| unsafe { &*process });
    let (client_ptr, level, primary_ptr, audit_id) =
        CapturedSubject::capture(th, pr).into_raw_fields();
    if let Some(level) = level {
        let level_slot = context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_SUBJECT_CONTEXT,
                ImpersonationLevel
            ))
            .cast::<u32>();
        // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
        unsafe { level_slot.write_unaligned(level) };
    }
    let audit_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            ProcessAuditId
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { audit_slot.write_unaligned(audit_id) };
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { client_slot.write_unaligned(client_ptr) };
    let primary_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            PrimaryToken
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { primary_slot.write_unaligned(primary_ptr) };
}

/// [`SeCaptureSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-secapturesubjectcontext):
/// record who the calling thread acts as: the token it impersonates,
/// if any, with the level at which it does; its process's primary
/// token; and the process's id for auditing. Both tokens are
/// referenced until [`SeReleaseSubjectContext`]. With no client token
/// `ImpersonationLevel` is left as the caller had it, as on Windows.
///
/// # Safety
/// `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
pub(crate) unsafe extern "C" fn SeCaptureSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    let (client_ptr, level, primary_ptr, audit_id) =
        crate::kcore::thread::with_running_thread(|th| {
            CapturedSubject::capture(Some(th), None).into_raw_fields()
        })
        .unwrap_or_else(|| CapturedSubject::capture(None, None).into_raw_fields());
    if let Some(level) = level {
        let level_slot = context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_SUBJECT_CONTEXT,
                ImpersonationLevel
            ))
            .cast::<u32>();
        // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
        unsafe { level_slot.write_unaligned(level) };
    }
    let audit_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            ProcessAuditId
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { audit_slot.write_unaligned(audit_id) };
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { client_slot.write_unaligned(client_ptr) };
    let primary_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            PrimaryToken
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { primary_slot.write_unaligned(primary_ptr) };
}

/// [`SeReleaseSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-sereleasesubjectcontext):
/// give up the references a capture took, and forget the tokens.
///
/// # Safety
/// `context` was filled in by [`SeCaptureSubjectContext`] and not
/// released since.
pub(crate) unsafe extern "C" fn SeReleaseSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    // SAFETY: per the contract.
    unsafe { release_subject_context(context) };
}

/// [`SeLockSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-selocksubjectcontext):
/// keep the subject's tokens from changing. Windows enters a critical
/// region and takes the token's lock shared, for the primary token and
/// again for a client token. NK's tokens never change, so the critical
/// regions are all there is to it; a driver sees them
/// (`KeAreApcsDisabled`).
///
/// # Safety
/// `context` is a captured subject context.
pub(crate) unsafe extern "C" fn SeLockSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    enter_critical_region();
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` points to a readable `SECURITY_SUBJECT_CONTEXT`.
    if !unsafe { client_slot.read_unaligned() }.is_null() {
        enter_critical_region();
    }
}

/// [`SeUnlockSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seunlocksubjectcontext):
/// undo [`SeLockSubjectContext`].
///
/// # Safety
/// `context` is a captured subject context the calling thread locked.
pub(crate) unsafe extern "C" fn SeUnlockSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    leave_critical_region();
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` points to a readable `SECURITY_SUBJECT_CONTEXT`.
    if !unsafe { client_slot.read_unaligned() }.is_null() {
        leave_critical_region();
    }
}

/// `SeCreateAccessState` (`ntifs.h` names it; Microsoft's file systems
/// call it): set up the access state of an open that asks for `desired`
/// access, in the caller's `state` and `aux`. As Windows fills them:
/// both zeroed; generic rights mapped when a mapping is given, which is
/// also kept in `aux`; everything asked for still to be granted, and
/// remembered as asked; the calling thread's subject captured; an
/// operation id of its own; the traverse flag when the subject's token
/// holds `SeChangeNotifyPrivilege` enabled; the privileges used so far
/// (none) kept in the state's own set, which `aux` points to.
///
/// # Safety
/// `state` is writable for an `ACCESS_STATE` and `aux` for an
/// `AUX_ACCESS_DATA`; `mapping` is null or points to a mapping.
#[deprecated(
    note = "NT export shim; interior code must call `security::token::create_access_state`"
)]
pub(crate) unsafe extern "C" fn SeCreateAccessState(
    state: *mut ACCESS_STATE,
    aux: *mut AUX_ACCESS_DATA,
    desired: u32,
    mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    let mapping = (!mapping.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `mapping` points to a readable `GENERIC_MAPPING`.
        unsafe { mapping.read_unaligned() }
    });
    let mut local_state = core::mem::MaybeUninit::<ACCESS_STATE>::zeroed();
    // SAFETY: all-zero `ACCESS_STATE` is a valid POD representation.
    let st = unsafe { local_state.assume_init_mut() };
    let mut local_aux = core::mem::MaybeUninit::<AUX_ACCESS_DATA>::zeroed();
    // SAFETY: all-zero `AUX_ACCESS_DATA` is a valid POD representation.
    let ax = unsafe { local_aux.assume_init_mut() };
    populate_access_state(st, ax, desired, mapping);
    st.AuxData = aux.cast();
    ax.PrivilegesUsed = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, Privileges))
        .cast();
    // SAFETY: `local_state` is fully initialized above.
    let st_val = unsafe { local_state.assume_init() };
    // SAFETY: `local_aux` is fully initialized above.
    let ax_val = unsafe { local_aux.assume_init() };
    // SAFETY: per the contract, `state` is writable for an `ACCESS_STATE`.
    unsafe { state.write_unaligned(st_val) };
    // SAFETY: per the contract, `aux` is writable for an `AUX_ACCESS_DATA`.
    unsafe { aux.write_unaligned(ax_val) };
    STATUS_SUCCESS
}

/// `SeDeleteAccessState`: end an access state from
/// [`SeCreateAccessState`]. What the open collected in the pool goes
/// back to it: a privilege set that outgrew the state's own, the
/// object's name and its type's name, a new object's security
/// descriptor nobody took. Then the subject is released.
///
/// # Safety
/// `state` was set up by `SeCreateAccessState` and not deleted since;
/// what it points to is as the routines that fill it left it.
#[deprecated(
    note = "NT export shim; interior code must call `security::token::delete_access_state`"
)]
pub(crate) unsafe extern "C" fn SeDeleteAccessState(state: *mut ACCESS_STATE) {
    let aux_slot = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, AuxData))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `state` is a readable `ACCESS_STATE` from `SeCreateAccessState`.
    let aux = unsafe { aux_slot.read_unaligned() }.cast::<AUX_ACCESS_DATA>();
    let privs_alloc_slot = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, PrivilegesAllocated))
        .cast::<u8>();
    // SAFETY: per the contract, `state` is a readable `ACCESS_STATE`.
    if unsafe { privs_alloc_slot.read() } != 0 && !aux.is_null() {
        let used_slot = aux
            .wrapping_byte_add(core::mem::offset_of!(AUX_ACCESS_DATA, PrivilegesUsed))
            .cast::<*mut nk_ntabi::se::PRIVILEGE_SET>();
        // SAFETY: `aux` is readable when `PrivilegesAllocated` is set.
        let used = unsafe { used_slot.read_unaligned() };
        // SAFETY: `used` is a pool block allocated for `state` when `PrivilegesAllocated` is set.
        drop(unsafe { pool::PoolBlock::adopt(used.cast()) });
    }
    for name_off in [
        core::mem::offset_of!(ACCESS_STATE, ObjectName),
        core::mem::offset_of!(ACCESS_STATE, ObjectTypeName),
    ] {
        let buf_slot = state
            .wrapping_byte_add(name_off + core::mem::offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>();
        // SAFETY: `buf_slot` points to `state.ObjectName.Buffer` or `state.ObjectTypeName.Buffer`.
        let buffer = unsafe { buf_slot.read_unaligned() };
        // SAFETY: non-null object/type name buffer is a pool block owned by `state`.
        drop(unsafe { pool::PoolBlock::adopt(buffer.cast()) });
    }
    if !aux.is_null() {
        let new_sd_slot = aux
            .wrapping_byte_add(core::mem::offset_of!(
                AUX_ACCESS_DATA,
                NewSecurityDescriptor
            ))
            .cast::<*mut c_void>();
        // SAFETY: non-null `aux` is a readable `AUX_ACCESS_DATA`.
        let new_sd = unsafe { new_sd_slot.read_unaligned() };
        if !new_sd.is_null() {
            // SAFETY: non-null `NewSecurityDescriptor` is a pool block owned by `aux`.
            drop(unsafe { pool::PoolBlock::adopt(new_sd.cast()) });
            // SAFETY: non-null `aux` is writable.
            unsafe { new_sd_slot.write_unaligned(core::ptr::null_mut()) };
        }
    }
    let subject = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, SubjectSecurityContext))
        .cast::<SECURITY_SUBJECT_CONTEXT>();
    // SAFETY: `subject` was captured in `SeCreateAccessState` and has not been released.
    unsafe { release_subject_context(subject) };
}

/// [`SeTokenType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokentype):
/// whether a token is a primary token (1) or an impersonation token
/// (2).
///
/// # Safety
/// `token` is a token object the caller holds a reference to.
pub(crate) unsafe extern "C" fn SeTokenType(token: *mut DriverToken) -> u32 {
    if token.is_null() {
        return TokenType::Primary as u32;
    }
    // SAFETY: per the contract.
    unsafe { resolve(token) }.map_or(TokenType::Primary as u32, |(tok, _)| tok.token_type as u32)
}

/// [`SeQueryInformationToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequeryinformationtoken):
/// what a token answers for `class` (`crate::lib::security::information`). Most
/// classes come back in a pool block the caller frees with
/// `ExFreePool`, whose address `*information` receives; the session
/// id, the integrity level and "is an app container" are 32-bit values
/// written where that address would go, as on Windows. A class NK does
/// not answer, and the impersonation level of a primary token, fail
/// with `STATUS_INVALID_INFO_CLASS` and write nothing.
///
/// # Safety
/// `token` is a token object the caller holds a reference to;
/// `information` is writable for a pointer.
pub(crate) unsafe extern "C" fn SeQueryInformationToken(
    token: *mut DriverToken,
    class: u32,
    information: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `token` is a live referenced token object.
    let Some((token, _)) = (unsafe { resolve(token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // Once for the length, then again with the address the block
    // has: its pointers are made from it.
    let length = match token_information(&token, class, 0) {
        Ok(Information::Value(value)) => {
            drop(token);
            // SAFETY: caller guarantees `information` is writable for a pointer-sized slot.
            unsafe { information.cast::<u32>().write_unaligned(value) };
            return STATUS_SUCCESS;
        }
        Ok(Information::Block(block)) => block.len(),
        Err(QueryError::NotFound) => return nk_ntabi::status::STATUS_NOT_FOUND,
        Err(QueryError::InvalidInfoClass) => {
            if crate::debug::trace_miss() {
                kprintln!("se-miss: SeQueryInformationToken(class={class}) -> InvalidInfoClass");
            }
            return STATUS_INVALID_INFO_CLASS;
        }
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(length, TAG_INFORMATION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    match token_information(&token, class, block.as_ptr() as u64) {
        Ok(Information::Block(bytes)) if bytes.len() == length => {
            // SAFETY: `block` is a fresh pool allocation of `length` bytes.
            unsafe {
                block
                    .as_mut_ptr()
                    .copy_from_nonoverlapping(bytes.as_ptr(), length)
            };
            drop(bytes);
            drop(token);
            let raw = block.as_mut_ptr().cast();
            crate::kcore::seh::drop_on_unwind(core::cell::Cell::new(Some(block)), |slot| {
                // SAFETY: caller guarantees `information` is writable.
                unsafe { information.write_unaligned(raw) };
                if let Some(owned) = slot.take() {
                    let _ = owned.into_raw();
                }
            });
            STATUS_SUCCESS
        }
        // A token does not change between the two questions.
        _ => crate::debug::bugcheck(format_args!(
            "a token answered a query differently the second time"
        )),
    }
}

/// [`SeQuerySessionIdToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysessionidtoken):
/// return the session identifier associated with `token`.
///
/// # Safety
/// `token` is a live token object; `session_id` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeQuerySessionIdToken(
    token: *mut DriverToken,
    session_id: *mut u32,
) -> NTSTATUS {
    if token.is_null() || session_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    let sid = match unsafe { DriverToken::classify(token) } {
        Some(TokenKind::Real(tb)) => tb.session_id(),
        Some(TokenKind::AccessInfo(pair)) => pair.0.session_id,
        None => return STATUS_INVALID_PARAMETER,
    };
    // SAFETY: checked non-null; `session_id` is writable per the contract.
    unsafe { session_id.write_unaligned(sid) };
    STATUS_SUCCESS
}

/// `SeSetSessionIdTokenWithLinked`: update the session identifier on a real
/// `TOKEN_TYPE` object (`ksecdd.sys`). NK tokens do not currently model linked
/// UAC tokens, so only the supplied token's session ID is updated.
///
/// # Safety
/// `token` is null or a live token object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeSetSessionIdTokenWithLinked(
    token: *mut DriverToken,
    session_id: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let Some(TokenKind::Real(tb)) = (unsafe { DriverToken::classify(token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    tb.set_session_id(session_id);
    STATUS_SUCCESS
}

/// [`SeTokenIsAdmin`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisadmin):
/// whether `token` carries an enabled `BUILTIN\Administrators` group SID.
///
/// # Safety
/// `token` is a live token object.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must call `security::token::is_token_admin`")]
pub(crate) unsafe extern "C" fn SeTokenIsAdmin(token: *mut DriverToken) -> u8 {
    if token.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let Some((tok, _)) = (unsafe { resolve(token) }) else {
        return 0;
    };
    u8::from(is_token_admin(&tok))
}

/// [`SeTokenImpersonationLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenimpersonationlevel):
/// return the `SECURITY_IMPERSONATION_LEVEL` recorded on `token`.
///
/// # Safety
/// `token` is a live token object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeTokenImpersonationLevel(token: *mut DriverToken) -> u32 {
    if token.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    let Some((tok, _)) = (unsafe { resolve(token) }) else {
        return 0;
    };
    tok.impersonation_level
}

/// [`RtlIsSandboxedToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlissandboxedtoken):
/// whether the subject's token is sandboxed ([`Token::is_sandboxed`]).
/// A null `subject_context` means the calling thread's subject, as on
/// Windows. Returns `0` for `KernelMode`.
///
/// # Safety
/// `subject_context` is null or a valid `SECURITY_SUBJECT_CONTEXT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn RtlIsSandboxedToken(
    subject_context: *const SECURITY_SUBJECT_CONTEXT,
    access_mode: i8,
) -> u8 {
    if access_mode == nk_ntabi::io::KERNEL_MODE {
        return 0;
    }
    if subject_context.is_null() {
        return u8::from(snapshot_current_effective().is_some_and(|tok| tok.is_sandboxed()));
    }
    // SAFETY: the caller passes a captured subject context (`# Safety`).
    let Some(tb) = (unsafe { effective_body(subject_context) }) else {
        return 0;
    };
    u8::from(tb.token().is_sandboxed())
}

/// [`SeLocateProcessImageName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-selocateprocessimagename):
/// allocate a pool block containing a `UNICODE_STRING` followed by the
/// process's UTF-16 image file name (empty for the System process). The caller
/// frees `*image_file_name` with `ExFreePool`.
///
/// # Safety
/// `process` is a live `EPROCESS`; `image_file_name` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeLocateProcessImageName(
    process: *mut process::Process,
    image_file_name: *mut *mut UNICODE_STRING,
) -> NTSTATUS {
    if process.is_null() || image_file_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `process` is a live `Process` (`SafeBody`) per contract.
    let proc = unsafe { &*process };
    let units: alloc::vec::Vec<u16> = if proc.is_system() {
        alloc::vec::Vec::new()
    } else if let Some(path) = proc.user_state().filter(|s| !s.image_path.is_empty()) {
        path.image_path.clone()
    } else {
        let raw = proc.image_file_name();
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        raw[..end].iter().map(|&b| u16::from(b)).collect()
    };
    let byte_len = units.len() * 2;
    let (Ok(len_u16), Ok(max_len_u16)) = (u16::try_from(byte_len), u16::try_from(byte_len + 2))
    else {
        return STATUS_NAME_TOO_LONG;
    };
    let total = size_of::<UNICODE_STRING>() + byte_len + 2;
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(total, TAG_INFORMATION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = block.as_mut_ptr();
    let buf = raw.wrapping_add(size_of::<UNICODE_STRING>()).cast::<u16>();
    if !units.is_empty() {
        // SAFETY: `block` has `byte_len + 2` bytes after the `UNICODE_STRING` header.
        unsafe { buf.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    }
    drop(units);
    // SAFETY: `block` is an aligned fresh pool allocation of at least `size_of::<UNICODE_STRING>()` bytes.
    unsafe {
        raw.cast::<UNICODE_STRING>().write(UNICODE_STRING {
            Length: len_u16,
            MaximumLength: max_len_u16,
            Buffer: buf,
        });
    }
    crate::kcore::seh::drop_on_unwind(core::cell::Cell::new(Some(block)), |slot| {
        // SAFETY: caller guarantees `image_file_name` is writable.
        unsafe { image_file_name.write_unaligned(raw.cast()) };
        if let Some(owned) = slot.take() {
            let _ = owned.into_raw();
        }
    });
    STATUS_SUCCESS
}
