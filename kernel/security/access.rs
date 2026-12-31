//! The access check and the privilege checks, as drivers call them.
//!
//! The rules are `crate::lib::security::access` and
//! `crate::lib::security::privilege`. Here the driver's structures are read
//! through raw pointers, the rules run on copies, and the answers are written
//! back where Windows writes them.

use super::{Copies, token};
pub(super) use crate::lib::security::access::{
    GenericMapping, Outcome, Request, Status, access_check,
};
pub(super) use crate::lib::security::token::{Luid, SE_PRIVILEGE_USED_FOR_ACCESS, Token};
pub(super) use crate::memory::pool;
pub(super) use core::ffi::c_void;
use nk_ntabi::ob::GENERIC_MAPPING;
use nk_ntabi::se::{LUID, LUID_AND_ATTRIBUTES, PRIVILEGE_SET, SECURITY_SUBJECT_CONTEXT};
use nk_ntabi::status::*;

/// Pool tag of privilege sets, Windows' own (`SePr`).
pub(super) const TAG_PRIVILEGES: u32 = u32::from_le_bytes(*b"SePr");

/// Convert a [`GENERIC_MAPPING`] reference into an `crate::lib::security`
/// [`GenericMapping`].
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

/// Shared access check helper for `SeAccessCheckFromState` and
/// `SeAccessCheckFromStateEx`.
///
/// # Safety
/// Same pointer validity contracts as `SeAccessCheck`.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn access_check_with_token(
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
            Err(e) if e == nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES) => {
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
) -> Result<u32, NtError> {
    let map = crate::lib::security::access::GenericMapping {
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
        let Some(p) = crate::lib::security::parse_relative(sd_bytes) else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        };
        parsed = p;
        parsed
    };
    // SAFETY: `subject` is a captured `SECURITY_SUBJECT_CONTEXT` with live token refs.
    let Some(snap) = unsafe { token::effective_body(subject) }.map(token::TokenBody::snapshot)
    else {
        return Err(nk_ntabi::nt_err!(STATUS_NO_TOKEN));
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
        Status::AccessDenied => Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED)),
        Status::PrivilegeNotHeld => Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD)),
        Status::BadImpersonationLevel => Err(nk_ntabi::nt_err!(STATUS_BAD_IMPERSONATION_LEVEL)),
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
) -> Result<u32, NtError> {
    let map = crate::lib::security::access::GenericMapping {
        read: mapping.GenericRead,
        write: mapping.GenericWrite,
        execute: mapping.GenericExecute,
        all: mapping.GenericAll,
    };
    let mapped = crate::lib::security::access::map_generic(desired, &map);
    let expand_max = |m: u32| {
        if m & crate::lib::security::access::MAXIMUM_ALLOWED != 0 {
            (m & !crate::lib::security::access::MAXIMUM_ALLOWED) | map.all
        } else {
            m
        }
    };
    if mode.is_user() && (desired & 0x00E0_0000) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    if mode.is_kernel() && !force_access_check {
        return Ok(expand_max(mapped) | previously_granted);
    }
    let Some(sd_bytes) = sd else {
        return Ok(expand_max(mapped) | previously_granted);
    };
    if mapped == 0 {
        if previously_granted == 0 {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        return Ok(previously_granted);
    }
    let subject = token::SubjectContext::capture();
    let Some(snap) = subject.effective_snapshot() else {
        return Err(nk_ntabi::nt_err!(STATUS_NO_TOKEN));
    };
    let Some(descriptor) = crate::lib::security::parse_relative(sd_bytes) else {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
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
        Status::AccessDenied => Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED)),
        Status::PrivilegeNotHeld => Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD)),
        Status::BadImpersonationLevel => Err(nk_ntabi::nt_err!(STATUS_BAD_IMPERSONATION_LEVEL)),
    }
}

/// A driver's `LUID` as one number.
pub(super) fn luid_of(luid: LUID) -> Luid {
    u64::from(luid.LowPart) | u64::from(luid.HighPart.cast_unsigned()) << 32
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
    let imp_ok =
        imp_level.is_none_or(|lvl| lvl >= crate::lib::security::token::SECURITY_IMPERSONATION);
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
    let imp_ok =
        imp_level.is_none_or(|lvl| lvl >= crate::lib::security::token::SECURITY_IMPERSONATION);
    imp_ok && tok.privilege_enabled(luid_of(privilege))
}

/// Requestor-scoped privilege check matching [`single_privilege_check`].
pub(crate) fn has_privilege(privilege: LUID, rq: &crate::syscall::capture::Requestor<'_>) -> bool {
    if rq.is_kernel() {
        return true;
    }
    single_privilege_check(privilege, crate::syscall::capture::PreviousMode::User)
}

/// Convenience wrapper around [`has_privilege`] for a
/// `crate::lib::security::token::SE_*_PRIVILEGE` LUID number.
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
pub(super) const fn set_size(count: u32) -> usize {
    core::mem::offset_of!(PRIVILEGE_SET, Privilege)
        + size_of::<LUID_AND_ATTRIBUTES>() * count as usize
}

/// Result of evaluating an NT access check on a captured descriptor and mapping.
pub(super) struct AccessCheckEval {
    pub(super) granted: u32,
    pub(super) status: NTSTATUS,
    pub(super) priv_set_bytes: Option<alloc::vec::Vec<u8>>,
    pub(super) priv_set_len_needed: u32,
}

/// Minimum length of `PRIVILEGE_SET` (header + 1 entry).
pub(super) const PRIVILEGE_SET_MIN_LEN_BYTES: u32 = PRIVILEGE_SET_MIN_LEN;

/// Evaluate an NT access check against `tok` and `captured_sd`, optionally
/// formatting the resulting `PRIVILEGE_SET` if `priv_buf_len` is `Some`.
/// Returns `Err((Some(needed), STATUS_BUFFER_TOO_SMALL))` when `priv_buf_len`
/// is too small to hold the formatted privilege set.
pub(super) fn evaluate_nt_access_check(
    tok: &crate::lib::security::token::Token,
    captured_sd: &super::Copies,
    desired_access: u32,
    mapping: &GENERIC_MAPPING,
    priv_buf_len: Option<u32>,
) -> Result<AccessCheckEval, (Option<u32>, NtError)> {
    let desc = captured_sd.parts();
    let imp_level = (tok.token_type == crate::lib::security::token::TokenType::Impersonation
        && tok.impersonation_level < crate::lib::security::token::SECURITY_IDENTIFICATION)
        .then_some(tok.impersonation_level);
    let gen_map = mapping_of_ref(mapping);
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
    let (priv_set_bytes, priv_set_len_needed) = if let Some(cap) = priv_buf_len {
        let priv_count = outcome.privileges.len();
        let req_ps_len = size_of::<PRIVILEGE_SET>()
            + priv_count.saturating_sub(1) * size_of::<LUID_AND_ATTRIBUTES>();
        let Ok(req_ps_len_u32) = u32::try_from(req_ps_len) else {
            return Err((None, nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL)));
        };
        let Ok(priv_count_u32) = u32::try_from(priv_count) else {
            return Err((None, nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL)));
        };
        if (cap as usize) < req_ps_len {
            return Err((
                Some(req_ps_len_u32),
                nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL),
            ));
        }
        let mut ps_out = alloc::vec![0u8; req_ps_len];
        ps_out[0..4].copy_from_slice(&priv_count_u32.to_le_bytes());
        ps_out[4..8].copy_from_slice(&0u32.to_le_bytes());
        for (i, &luid) in outcome.privileges.iter().enumerate() {
            let off = 8 + i * size_of::<LUID_AND_ATTRIBUTES>();
            ps_out[off..off + 4].copy_from_slice(&luid_low32(luid).to_le_bytes());
            ps_out[off + 4..off + 8].copy_from_slice(&((luid >> 32) as u32).to_le_bytes());
            ps_out[off + 8..off + 12].copy_from_slice(
                &crate::lib::security::token::SE_PRIVILEGE_USED_FOR_ACCESS.to_le_bytes(),
            );
        }
        (Some(ps_out), req_ps_len_u32)
    } else {
        (None, 0)
    };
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
    Ok(AccessCheckEval {
        granted: outcome.granted,
        status: nt_status,
        priv_set_bytes,
        priv_set_len_needed,
    })
}

/// Say who an access check refused and what refused them: the token's
/// user and groups (each with its attributes) as an `se-access-token:`
/// line, and an `se-access-ace:` line for each entry of the descriptor's
/// DACL, so a refusal in the log can be read without another boot.
fn trace_refused(tok: &crate::lib::security::token::Token, desc: &crate::lib::security::Parts<'_>) {
    let text = |sid: &[u8]| crate::lib::security::sddl::sid_string(sid).unwrap_or_default();
    // The whole line is made before it is printed: the console is written
    // at HIGH_LEVEL, where nothing may allocate.
    let mut groups = alloc::string::String::new();
    for group in &tok.groups {
        groups += &alloc::format!(" {}/{:#x}", text(group.sid.as_bytes()), group.attributes);
    }
    kprintln!(
        "se-access-token: user={} groups:{groups}",
        text(tok.user.sid.as_bytes())
    );
    for ace in desc
        .dacl()
        .into_iter()
        .flat_map(crate::lib::security::acl::aces)
    {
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

/// Snapshot the calling thread's impersonation token for
/// `NtAccessCheckAndAuditAlarm` / `NtAccessCheckByTypeAndAuditAlarm`.
pub(super) fn snapshot_impersonation_for_audit()
-> Result<crate::lib::security::token::Token, NtError> {
    use nk_ntabi::status::STATUS_NO_IMPERSONATION_TOKEN;
    let (imp_tok, imp_level) = crate::kcore::thread::CurrentThread::get()
        .and_then(|t| t.impersonation_token())
        .ok_or(nk_ntabi::nt_err!(STATUS_NO_IMPERSONATION_TOKEN))?;
    let mut tok = imp_tok.snapshot();
    tok.impersonation_level = imp_level;
    Ok(tok)
}

/// Wrapper struct pointed to by `SE_ACCESS_REQUEST.SecurityDescriptor` (16 bytes).
#[repr(C)]
pub(super) struct SeSdWrapper {
    pub(super) size: u32,
    flags: u32,
    pub(super) sd: *mut c_void,
}

/// Request structure passed to `SeAccessCheckEx` (0x38 bytes, verified against
/// Windows 10 `ntoskrnl`).
#[repr(C)]
pub(crate) struct SE_ACCESS_REQUEST {
    pub(super) size: u32,
    flags: u32,
    pub(super) sd_wrapper: *const SeSdWrapper,
    pub(super) desired_access: u32,
    pub(super) previously_granted_access: u32,
    _pad: u64,
    pub(super) generic_mapping: *const GENERIC_MAPPING,
    _extra: [u64; 2],
}

/// Reply structure passed to `SeAccessCheckEx` (0x28 bytes, verified against
/// Windows 10 `ntoskrnl`).
#[repr(C)]
pub(crate) struct SE_ACCESS_REPLY {
    pub(super) size: u32,
    flags: u32,
    pub(super) granted_access: *mut u32,
    pub(super) access_status: *mut NTSTATUS,
    access_reasons: *mut c_void,
    pub(super) privileges: *mut *mut PRIVILEGE_SET,
}
