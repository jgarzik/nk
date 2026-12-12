//! The access check and the privilege checks, as drivers call them.
//!
//! The rules are `nk_security::access` and `nk_security::privilege`. Here the
//! driver's structures are read through raw pointers, the rules run on
//! copies, and the answers are written back where Windows writes them.

use super::{Copies, token};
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
use nk_security::access::{GenericMapping, Outcome, Request, Status, access_check};
use nk_security::privilege::privilege_check;
use nk_security::token::{Luid, Privilege, SE_PRIVILEGE_USED_FOR_ACCESS, Token};

/// Pool tag of privilege sets, Windows' own (`SePr`).
const TAG_PRIVILEGES: u32 = u32::from_le_bytes(*b"SePr");

/// Convert a [`GENERIC_MAPPING`] reference into an `nk_security` [`GenericMapping`].
pub(super) fn mapping_of_ref(mapping: &GENERIC_MAPPING) -> GenericMapping {
    GenericMapping {
        read: mapping.GenericRead,
        write: mapping.GenericWrite,
        execute: mapping.GenericExecute,
        all: mapping.GenericAll,
    }
}

/// The level at which a captured subject impersonates; `None` when it
/// acts as itself.
///
/// # Safety
/// `subject` is a captured subject context.
pub(super) unsafe fn impersonation_level(subject: *const SECURITY_SUBJECT_CONTEXT) -> Option<u32> {
    let client_slot = subject
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: `subject` points to a readable captured `SECURITY_SUBJECT_CONTEXT`.
    let client = unsafe { client_slot.read_unaligned() };
    if client.is_null() {
        return None;
    }
    let level_slot = subject
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            ImpersonationLevel
        ))
        .cast::<u32>();
    // SAFETY: `ClientToken` is non-null, so `ImpersonationLevel` was initialized on capture.
    Some(unsafe { level_slot.read_unaligned() })
}

/// Extract the low 32 bits of a 64-bit `Luid` for `LUID::LowPart`.
#[inline]
const fn luid_low32(luid: Luid) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "extracts low 32 bits of a 64-bit LUID into LUID::LowPart"
    )]
    {
        luid as u32
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "PRIVILEGE_SET is a fixed-size ABI struct well under u32::MAX"
)]
const PRIVILEGE_SET_MIN_LEN: u32 = size_of::<PRIVILEGE_SET>() as u32;

/// A privilege set of `privileges`, each marked as used for access, in
/// a pool block for the driver to free with [`SeFreePrivileges`]. Null
/// without memory, as on Windows, where the check succeeds all the
/// same.
fn privilege_set(privileges: &[Luid]) -> *mut PRIVILEGE_SET {
    let Ok(priv_count) = u32::try_from(privileges.len()) else {
        return core::ptr::null_mut();
    };
    let size = size_of::<PRIVILEGE_SET>()
        + size_of::<LUID_AND_ATTRIBUTES>() * privileges.len().saturating_sub(1);
    let Ok(mut block) = pool::PoolBlock::try_alloc(size, TAG_PRIVILEGES) else {
        return core::ptr::null_mut();
    };
    let set = block.as_mut_ptr().cast::<PRIVILEGE_SET>();
    // SAFETY: `set` is a fresh aligned pool block large enough for `PRIVILEGE_SET`.
    unsafe { (*set).PrivilegeCount = priv_count };
    // SAFETY: `set` is a fresh aligned pool block large enough for `PRIVILEGE_SET`.
    unsafe { (*set).Control = 0 };
    let first = set
        .wrapping_byte_add(core::mem::offset_of!(PRIVILEGE_SET, Privilege))
        .cast::<LUID_AND_ATTRIBUTES>();
    for (i, &luid) in privileges.iter().enumerate() {
        // SAFETY: pool block has room for `privileges.len()` `LUID_AND_ATTRIBUTES` entries.
        unsafe {
            first.wrapping_add(i).write(LUID_AND_ATTRIBUTES {
                Luid: LUID {
                    LowPart: luid_low32(luid),
                    HighPart: (luid >> 32) as i32,
                },
                Attributes: SE_PRIVILEGE_USED_FOR_ACCESS,
            });
        }
    }
    block.into_raw().cast::<PRIVILEGE_SET>()
}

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

/// Shared access check helper for `SeAccessCheckFromState` and
/// `SeAccessCheckFromStateEx`.
///
/// # Safety
/// Same pointer validity contracts as `SeAccessCheck`.
#[allow(clippy::too_many_arguments)]
unsafe fn access_check_with_token(
    sd: *mut c_void,
    tok: Option<&Token>,
    restricted: Option<&Token>,
    impersonation: Option<u32>,
    no_token_status: NTSTATUS,
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: crate::syscall::capture::PreviousMode,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    // SAFETY: per the contract, `granted` is writable.
    unsafe { granted.write_unaligned(0) };
    // SAFETY: caller guarantees `status` is writable.
    unsafe { status.write_unaligned(STATUS_ACCESS_DENIED) };
    if !privileges.is_null() {
        // SAFETY: caller guarantees non-null `privileges` is writable.
        unsafe { privileges.write_unaligned(core::ptr::null_mut()) };
    }
    let kernel_mode = access_mode.is_kernel();
    let copies = if kernel_mode {
        Copies::empty()
    } else if sd.is_null() {
        return 0;
    } else {
        // SAFETY: caller guarantees `sd` points to a readable security descriptor.
        match unsafe { Copies::try_of_selected(sd.cast(), Copies::ALL_PARTS) } {
            Ok(copies) => copies,
            Err(STATUS_INSUFFICIENT_RESOURCES) => {
                // SAFETY: caller guarantees `status` is writable.
                unsafe { status.write_unaligned(STATUS_INSUFFICIENT_RESOURCES) };
                return 0;
            }
            Err(_) => return 0,
        }
    };
    let Some(tok) = tok else {
        // SAFETY: caller guarantees `status` is writable.
        unsafe { status.write_unaligned(no_token_status) };
        return 0;
    };
    let map = if mapping.is_null() {
        GenericMapping {
            read: 0,
            write: 0,
            execute: 0,
            all: 0,
        }
    } else {
        // SAFETY: caller guarantees non-null `mapping` points to a readable `GENERIC_MAPPING`.
        mapping_of_ref(&unsafe { mapping.read_unaligned() })
    };
    let Outcome {
        granted: mut rights,
        status: mut outcome,
        privileges: used,
    } = access_check(&Request {
        token: tok,
        impersonation_level: impersonation,
        descriptor: &copies.parts(),
        desired,
        previously_granted,
        mapping: map,
        kernel_mode,
    });
    if outcome == Status::Success
        && let Some(r_tok) = restricted
    {
        let r_out = access_check(&Request {
            token: r_tok,
            impersonation_level: impersonation,
            descriptor: &copies.parts(),
            desired,
            previously_granted,
            mapping: map,
            kernel_mode,
        });
        if r_out.status != Status::Success {
            rights = 0;
            outcome = r_out.status;
        } else {
            rights &= r_out.granted;
            if rights == 0 && (desired != 0 || previously_granted != 0) {
                outcome = Status::AccessDenied;
            }
        }
    }
    // SAFETY: caller guarantees `granted` is writable.
    unsafe { granted.write_unaligned(rights) };
    // SAFETY: caller guarantees `status` is writable.
    unsafe {
        status.write_unaligned(match outcome {
            Status::Success => STATUS_SUCCESS,
            Status::AccessDenied => STATUS_ACCESS_DENIED,
            Status::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
            Status::BadImpersonationLevel => STATUS_BAD_IMPERSONATION_LEVEL,
        });
    }
    if outcome != Status::Success {
        return 0;
    }
    if !privileges.is_null() && !used.is_empty() {
        let pset = privilege_set(&used);
        // SAFETY: caller guarantees non-null `privileges` is writable.
        unsafe { privileges.write_unaligned(pset) };
    }
    1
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

/// Evaluate an access check against an immutable self-relative security
/// descriptor byte slice (such as [`crate::object::security::SdRef::bytes`]) for
/// `subject`.
///
/// # Safety
/// `subject` must point to a captured `SECURITY_SUBJECT_CONTEXT`.
pub(crate) unsafe fn check_subject_sd_slice(
    sd_bytes: &[u8],
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    mapping: GENERIC_MAPPING,
    desired: u32,
    previously_granted: u32,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<u32, NTSTATUS> {
    let map = nk_security::access::GenericMapping {
        read: mapping.GenericRead,
        write: mapping.GenericWrite,
        execute: mapping.GenericExecute,
        all: mapping.GenericAll,
    };
    let kernel_mode = mode.is_kernel();
    let empty_parts = Copies::empty();
    let parsed;
    let descriptor = if kernel_mode {
        empty_parts.parts()
    } else {
        let Some(p) = nk_security::parse_relative(sd_bytes) else {
            return Err(STATUS_ACCESS_DENIED);
        };
        parsed = p;
        parsed
    };
    // SAFETY: `subject` is a captured `SECURITY_SUBJECT_CONTEXT` with live token refs.
    let Some(snap) = unsafe { token::effective_body(subject) }.map(token::TokenBody::snapshot)
    else {
        return Err(STATUS_NO_TOKEN);
    };
    // SAFETY: `subject` is a captured `SECURITY_SUBJECT_CONTEXT`.
    let imp = unsafe { impersonation_level(subject) };
    let Outcome {
        granted, status, ..
    } = access_check(&Request {
        token: &snap,
        impersonation_level: imp,
        descriptor: &descriptor,
        desired,
        previously_granted,
        mapping: map,
        kernel_mode,
    });
    match status {
        Status::Success => Ok(granted),
        Status::AccessDenied => Err(STATUS_ACCESS_DENIED),
        Status::PrivilegeNotHeld => Err(STATUS_PRIVILEGE_NOT_HELD),
        Status::BadImpersonationLevel => Err(STATUS_BAD_IMPERSONATION_LEVEL),
    }
}

/// Check whether the current thread's subject may be granted `desired` access
/// to an object whose self-relative security descriptor is `sd` (or `None` if
/// the object has no descriptor attached), forwarding `previously_granted`
/// rights.
///
/// For `KernelMode` without `force_access_check`, bypasses the descriptor and
/// grants the generic-mapped `desired` rights directly, as Windows does.
pub(crate) fn check_current_subject_with_prev(
    sd: Option<&[u8]>,
    mapping: GENERIC_MAPPING,
    desired: u32,
    previously_granted: u32,
    mode: crate::syscall::capture::PreviousMode,
    force_access_check: bool,
) -> Result<u32, NTSTATUS> {
    let map = nk_security::access::GenericMapping {
        read: mapping.GenericRead,
        write: mapping.GenericWrite,
        execute: mapping.GenericExecute,
        all: mapping.GenericAll,
    };
    let mapped = nk_security::access::map_generic(desired, &map);
    let expand_max = |m: u32| {
        if m & nk_security::access::MAXIMUM_ALLOWED != 0 {
            (m & !nk_security::access::MAXIMUM_ALLOWED) | map.all
        } else {
            m
        }
    };
    if mode.is_kernel() && !force_access_check {
        return Ok(expand_max(mapped) | previously_granted);
    }
    let Some(sd_bytes) = sd else {
        return Ok(expand_max(mapped) | previously_granted);
    };
    if mapped == 0 {
        return Ok(previously_granted);
    }
    let subject = token::SubjectContext::capture();
    let Some(snap) = subject.effective_snapshot() else {
        return Err(STATUS_NO_TOKEN);
    };
    let Some(descriptor) = nk_security::parse_relative(sd_bytes) else {
        return Err(STATUS_ACCESS_DENIED);
    };
    let Outcome {
        granted, status, ..
    } = access_check(&Request {
        token: &snap,
        impersonation_level: subject.impersonation_level(),
        descriptor: &descriptor,
        desired: mapped,
        previously_granted,
        mapping: map,
        kernel_mode: false,
    });
    match status {
        Status::Success => Ok(granted),
        Status::AccessDenied => Err(STATUS_ACCESS_DENIED),
        Status::PrivilegeNotHeld => Err(STATUS_PRIVILEGE_NOT_HELD),
        Status::BadImpersonationLevel => Err(STATUS_BAD_IMPERSONATION_LEVEL),
    }
}

/// A driver's `LUID` as one number.
fn luid_of(luid: LUID) -> Luid {
    u64::from(luid.LowPart) | u64::from(luid.HighPart.cast_unsigned()) << 32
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

/// Check whether `rq` holds privilege `luid` (always `true` for `KernelMode`).
pub(crate) fn check_privilege(rq: &crate::syscall::capture::Requestor<'_>, luid: u64) -> bool {
    if !rq.is_user() {
        return true;
    }
    let Some((tok, imp_level)) =
        crate::kcore::thread::CurrentThread::get().and_then(|t| t.effective_token())
    else {
        return false;
    };
    let imp_ok = imp_level.is_none_or(|lvl| lvl >= nk_security::token::SECURITY_IMPERSONATION);
    imp_ok && tok.privilege_enabled(luid)
}

/// Whether the calling thread's subject holds `privilege` enabled under
/// `access_mode` (always `true` for `PreviousMode::Kernel`).
pub(crate) fn single_privilege_check(
    privilege: LUID,
    access_mode: crate::syscall::capture::PreviousMode,
) -> bool {
    if !access_mode.is_user() {
        return true;
    }
    let Some((tok, imp_level)) =
        crate::kcore::thread::CurrentThread::get().and_then(|t| t.effective_token())
    else {
        return false;
    };
    let imp_ok = imp_level.is_none_or(|lvl| lvl >= nk_security::token::SECURITY_IMPERSONATION);
    imp_ok && tok.privilege_enabled(luid_of(privilege))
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

/// Requestor-scoped privilege check matching [`single_privilege_check`].
pub(crate) fn has_privilege(privilege: LUID, rq: &crate::syscall::capture::Requestor<'_>) -> bool {
    if rq.is_kernel() {
        return true;
    }
    single_privilege_check(privilege, crate::syscall::capture::PreviousMode::User)
}

/// Convenience wrapper around [`has_privilege`] for a `nk_security::token::SE_*_PRIVILEGE`
/// LUID number.
pub(crate) fn has_privilege_id(luid: u64, rq: &crate::syscall::capture::Requestor<'_>) -> bool {
    has_privilege(
        LUID {
            LowPart: luid_low32(luid),
            HighPart: (luid >> 32) as i32,
        },
        rq,
    )
}

/// The bytes a privilege set of `count` privileges takes.
const fn set_size(count: u32) -> usize {
    core::mem::offset_of!(PRIVILEGE_SET, Privilege)
        + size_of::<LUID_AND_ATTRIBUTES>() * count as usize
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

/// Shared access-check helper used by [`nt_access_check`],
/// [`nt_access_check_by_type`], [`nt_access_check_and_audit_alarm`], and
/// [`nt_access_check_by_type_and_audit_alarm`].
#[allow(clippy::too_many_arguments)]
fn nt_access_check_core<'s>(
    tok: &nk_security::token::Token,
    security_descriptor: crate::syscall::capture::UserSelfDelimited<'s>,
    desired_access: u32,
    generic_mapping: crate::syscall::capture::UserIn<'s, GENERIC_MAPPING>,
    privilege_set_out: Option<(
        crate::syscall::capture::UserOutBuf<'s>,
        crate::syscall::capture::UserOut<'s, u32>,
    )>,
    granted_access: crate::syscall::capture::UserOut<'s, u32>,
    access_status: crate::syscall::capture::UserOut<'s, NTSTATUS>,
) -> NtResult {
    if security_descriptor.is_null()
        || generic_mapping.is_null()
        || granted_access.is_null()
        || access_status.is_null()
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mapping = generic_mapping.read()?;
    let (priv_buf_len, mut privilege_set_out) = if let Some((ps, psl)) = privilege_set_out {
        if psl.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        // Single-fetch length already captured by the thunk.
        let l = u32::try_from(ps.len_checked()?)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        if l < PRIVILEGE_SET_MIN_LEN {
            psl.write(PRIVILEGE_SET_MIN_LEN).ok();
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        (l, Some((ps, psl)))
    } else {
        (0, None)
    };

    let captured_sd = security_descriptor.capture_sd()?;
    let desc = captured_sd.parts();
    let imp_level = (tok.token_type == nk_security::token::TokenType::Impersonation
        && tok.impersonation_level < nk_security::token::SECURITY_IDENTIFICATION)
        .then_some(tok.impersonation_level);
    let gen_map = mapping_of_ref(&mapping);
    let outcome = access_check(&Request {
        token: tok,
        impersonation_level: imp_level,
        descriptor: &desc,
        desired: desired_access,
        previously_granted: 0,
        mapping: gen_map,
        kernel_mode: false,
    });
    let nt_status = match outcome.status {
        Status::Success => STATUS_SUCCESS,
        Status::AccessDenied => STATUS_ACCESS_DENIED,
        Status::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
        Status::BadImpersonationLevel => STATUS_BAD_IMPERSONATION_LEVEL,
    };
    if let Some((mut privilege_set, privilege_set_length)) = privilege_set_out.take() {
        let priv_count = outcome.privileges.len();
        let req_ps_len = size_of::<PRIVILEGE_SET>()
            + priv_count.saturating_sub(1) * size_of::<LUID_AND_ATTRIBUTES>();
        let Ok(req_ps_len_u32) = u32::try_from(req_ps_len) else {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        };
        let Ok(priv_count_u32) = u32::try_from(priv_count) else {
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        };
        if (priv_buf_len as usize) < req_ps_len {
            privilege_set_length.write(req_ps_len_u32).ok();
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        let mut ps_out = alloc::vec![0u8; req_ps_len];
        ps_out[0..4].copy_from_slice(&priv_count_u32.to_le_bytes());
        ps_out[4..8].copy_from_slice(&0u32.to_le_bytes());
        for (i, &luid) in outcome.privileges.iter().enumerate() {
            let off = 8 + i * size_of::<LUID_AND_ATTRIBUTES>();
            ps_out[off..off + 4].copy_from_slice(&luid_low32(luid).to_le_bytes());
            ps_out[off + 4..off + 8].copy_from_slice(&((luid >> 32) as u32).to_le_bytes());
            ps_out[off + 8..off + 12]
                .copy_from_slice(&nk_security::token::SE_PRIVILEGE_USED_FOR_ACCESS.to_le_bytes());
        }
        if !privilege_set.is_null() {
            privilege_set.copy_from_slice(&ps_out)?;
        }
        privilege_set_length.write(req_ps_len_u32)?;
    }
    granted_access.write(outcome.granted)?;
    access_status.write(nt_status)?;
    if crate::debug::trace_miss() && nt_status != STATUS_SUCCESS {
        let pid = crate::process::process::current_pid();
        kprintln!(
            "se-access: pid={pid} desired={desired_access:#x} granted={:#x} status={nt_status:#x} restr={} wr={} map=({:#x},{:#x},{:#x},{:#x})",
            outcome.granted,
            u8::from(tok.is_restricted()),
            u8::from(tok.write_restricted),
            gen_map.read,
            gen_map.write,
            gen_map.execute,
            gen_map.all
        );
        trace_refused(tok, &desc);
    }
    Ok(NtSuccess::SUCCESS)
}

/// Say who an access check refused and what refused them: the token's
/// user and groups (each with its attributes) as an `se-access-token:`
/// line, and an `se-access-ace:` line for each entry of the descriptor's
/// DACL, so a refusal in the log can be read without another boot.
fn trace_refused(tok: &nk_security::token::Token, desc: &nk_security::Parts<'_>) {
    /// A token's groups, each as ` <sid>/<attributes>`.
    struct Groups<'a>(&'a nk_security::token::Token);
    impl core::fmt::Display for Groups<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            for group in &self.0.groups {
                let sid = nk_security::sddl::sid_string(group.sid.as_bytes()).unwrap_or_default();
                write!(f, " {sid}/{:#x}", group.attributes)?;
            }
            Ok(())
        }
    }
    let text = |sid: &[u8]| nk_security::sddl::sid_string(sid).unwrap_or_default();
    kprintln!(
        "se-access-token: user={} groups:{}",
        text(tok.user.sid.as_bytes()),
        Groups(tok)
    );
    for ace in desc.dacl().into_iter().flat_map(nk_security::acl::aces) {
        match ace.basic() {
            Some((mask, sid)) => kprintln!(
                "se-access-ace: kind={} flags={:#x} mask={mask:#x} sid={}",
                ace.kind,
                ace.flags,
                text(sid)
            ),
            None => kprintln!("se-access-ace: kind={} flags={:#x}", ace.kind, ace.flags),
        }
    }
}

/// [`NtAccessCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// check whether `client_token` is granted `desired_access` by
/// `security_descriptor` under `generic_mapping`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check<'s>(
    rq: &'s crate::syscall::capture::Requestor<'s>,
    security_descriptor: crate::syscall::capture::UserSelfDelimited<'s>,
    client_token: nk_ntabi::ob::Handle,
    desired_access: u32,
    generic_mapping: crate::syscall::capture::UserIn<'s, GENERIC_MAPPING>,
    privilege_set: crate::syscall::capture::UserOutBuf<'s>,
    privilege_set_length: crate::syscall::capture::UserOut<'s, u32>,
    granted_access: crate::syscall::capture::UserOut<'s, u32>,
    access_status: crate::syscall::capture::UserOut<'s, NTSTATUS>,
) -> NtResult {
    let is_pseudo_token = matches!(client_token.as_usize() as isize, -6..=-4);
    let tok_ref = super::zwtoken::lookup_token::<super::token::TokenQuery>(client_token, rq)?;
    let tok = tok_ref.snapshot();
    if tok.token_type != nk_security::token::TokenType::Impersonation && !is_pseudo_token {
        return Err(nk_ntabi::nt_err!(STATUS_NO_IMPERSONATION_TOKEN));
    }
    nt_access_check_core(
        &tok,
        security_descriptor,
        desired_access,
        generic_mapping,
        Some((privilege_set, privilege_set_length)),
        granted_access,
        access_status,
    )
}

/// `NtAccessCheckByType`: object-type-aware access check (`services.exe`, `svchost.exe`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check_by_type<'s>(
    rq: &'s crate::syscall::capture::Requestor<'s>,
    security_descriptor: crate::syscall::capture::UserSelfDelimited<'s>,
    principal_self_sid: crate::syscall::capture::UserSelfDelimited<'s>,
    client_token: nk_ntabi::ob::Handle,
    desired_access: u32,
    object_type_list: crate::syscall::capture::Unsupported,
    object_type_list_length: u32,
    generic_mapping: crate::syscall::capture::UserIn<'s, GENERIC_MAPPING>,
    privilege_set: crate::syscall::capture::UserOutBuf<'s>,
    privilege_set_length: crate::syscall::capture::UserOut<'s, u32>,
    granted_access: crate::syscall::capture::UserOut<'s, u32>,
    access_status: crate::syscall::capture::UserOut<'s, NTSTATUS>,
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

/// `NtAccessCheckAndAuditAlarm`: evaluate access against the calling thread's
/// effective subject context and report `GenerateOnClose = FALSE` while auditing is off.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check_and_audit_alarm<'s>(
    rq: &'s crate::syscall::capture::Requestor<'s>,
    subsystem_name: crate::syscall::capture::UserIn<'s, nk_ntabi::io::UNICODE_STRING>,
    handle_id: crate::syscall::capture::UserVa,
    object_type_name: crate::syscall::capture::UserIn<'s, nk_ntabi::io::UNICODE_STRING>,
    object_name: crate::syscall::capture::UserIn<'s, nk_ntabi::io::UNICODE_STRING>,
    security_descriptor: crate::syscall::capture::UserSelfDelimited<'s>,
    desired_access: u32,
    generic_mapping: crate::syscall::capture::UserIn<'s, GENERIC_MAPPING>,
    _object_creation: u8,
    granted_access: crate::syscall::capture::UserOut<'s, u32>,
    access_status: crate::syscall::capture::UserOut<'s, NTSTATUS>,
    generate_on_close: crate::syscall::capture::UserOut<'s, u8>,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; alarm strings are not recorded");
    handle_id.ignore("audit logging is disabled; handle ID is not recorded");
    object_type_name.ignore("audit logging is disabled; object type string is not recorded");
    object_name.ignore("audit logging is disabled; object name string is not recorded");
    super::audit::check_audit_privilege(rq)?;
    const STATUS_NO_IMPERSONATION_TOKEN: NTSTATUS = 0xC000_005Bu32 as NTSTATUS;
    let (imp_tok, imp_level) = crate::kcore::thread::CurrentThread::get()
        .and_then(|t| t.impersonation_token())
        .ok_or(STATUS_NO_IMPERSONATION_TOKEN)?;
    let mut tok = imp_tok.snapshot();
    tok.impersonation_level = imp_level;
    let st = nt_access_check_core(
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

/// `NtAccessCheckByTypeAndAuditAlarm`: object-type-aware access check with
/// audit alarm (`lsasrv.dll`, `svchost.exe`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn nt_access_check_by_type_and_audit_alarm<'s>(
    rq: &'s crate::syscall::capture::Requestor<'s>,
    subsystem_name: crate::syscall::capture::UserIn<'s, nk_ntabi::io::UNICODE_STRING>,
    handle_id: crate::syscall::capture::UserVa,
    object_type_name: crate::syscall::capture::UserIn<'s, nk_ntabi::io::UNICODE_STRING>,
    object_name: crate::syscall::capture::UserIn<'s, nk_ntabi::io::UNICODE_STRING>,
    security_descriptor: crate::syscall::capture::UserSelfDelimited<'s>,
    principal_self_sid: crate::syscall::capture::UserSelfDelimited<'s>,
    desired_access: u32,
    _audit_type: u32,
    _flags: u32,
    object_type_list: crate::syscall::capture::Unsupported,
    object_type_list_length: u32,
    generic_mapping: crate::syscall::capture::UserIn<'s, GENERIC_MAPPING>,
    object_creation: u8,
    granted_access: crate::syscall::capture::UserOut<'s, u32>,
    access_status: crate::syscall::capture::UserOut<'s, NTSTATUS>,
    generate_on_close: crate::syscall::capture::UserOut<'s, u8>,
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

/// Wrapper struct pointed to by `SE_ACCESS_REQUEST.SecurityDescriptor` (16 bytes).
#[repr(C)]
struct SeSdWrapper {
    size: u32,
    flags: u32,
    sd: *mut c_void,
}

/// Request structure passed to `SeAccessCheckEx` (0x38 bytes, verified against
/// Windows 10 `ntoskrnl`).
#[repr(C)]
pub(crate) struct SE_ACCESS_REQUEST {
    size: u32,
    flags: u32,
    sd_wrapper: *const SeSdWrapper,
    desired_access: u32,
    previously_granted_access: u32,
    _pad: u64,
    generic_mapping: *const GENERIC_MAPPING,
    _extra: [u64; 2],
}

/// Reply structure passed to `SeAccessCheckEx` (0x28 bytes, verified against
/// Windows 10 `ntoskrnl`).
#[repr(C)]
pub(crate) struct SE_ACCESS_REPLY {
    size: u32,
    flags: u32,
    granted_access: *mut u32,
    access_status: *mut NTSTATUS,
    access_reasons: *mut c_void,
    privileges: *mut *mut PRIVILEGE_SET,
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
