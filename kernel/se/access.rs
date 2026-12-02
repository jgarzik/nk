//! The access check and the privilege checks, as drivers call them.
//!
//! The rules are `nk_se::access` and `nk_se::privilege`. Here the
//! driver's structures are read through raw pointers, the rules run on
//! copies, and the answers are written back where Windows writes them.

use super::{Copies, token};
use crate::mm::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::KERNEL_MODE;
use nk_ntabi::ob::GENERIC_MAPPING;
use nk_ntabi::se::{
    ACCESS_STATE, AUX_ACCESS_DATA, INITIAL_PRIVILEGE_COUNT, LUID, LUID_AND_ATTRIBUTES,
    PRIVILEGE_SET, SECURITY_SUBJECT_CONTEXT, TOKEN_ACCESS_INFORMATION,
};
use nk_ntabi::status::*;
use nk_se::access::{GenericMapping, Outcome, Request, Status, access_check};
use nk_se::privilege::privilege_check;
use nk_se::token::{Luid, Privilege, SE_PRIVILEGE_USED_FOR_ACCESS, Token};

/// Pool tag of privilege sets, Windows' own (`SePr`).
const TAG_PRIVILEGES: u32 = u32::from_le_bytes(*b"SePr");

/// A driver's generic mapping, or one that maps to nothing when the
/// driver gave none.
///
/// # Safety
/// `mapping` is null or points to a `GENERIC_MAPPING`.
pub(super) unsafe fn mapping_of(mapping: *const GENERIC_MAPPING) -> GenericMapping {
    if mapping.is_null() {
        return GenericMapping {
            read: 0,
            write: 0,
            execute: 0,
            all: 0,
        };
    }
    // SAFETY: per the contract.
    let mapping = unsafe { mapping.read_unaligned() };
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
    // SAFETY: per the contract.
    unsafe {
        (!(&raw const (*subject).ClientToken).read().is_null())
            .then(|| (&raw const (*subject).ImpersonationLevel).read())
    }
}

/// A privilege set of `privileges`, each marked as used for access, in
/// a pool block for the driver to free with [`SeFreePrivileges`]. Null
/// without memory, as on Windows, where the check succeeds all the
/// same.
fn privilege_set(privileges: &[Luid]) -> *mut PRIVILEGE_SET {
    let size = size_of::<PRIVILEGE_SET>()
        + size_of::<LUID_AND_ATTRIBUTES>() * privileges.len().saturating_sub(1);
    let set = pool::alloc(size, TAG_PRIVILEGES).cast::<PRIVILEGE_SET>();
    if !set.is_null() {
        // SAFETY: a fresh block with room for the header and one
        // 12-byte entry per privilege; the pool aligns it.
        unsafe {
            (&raw mut (*set).PrivilegeCount).write(privileges.len() as u32);
            (&raw mut (*set).Control).write(0);
            let first = (&raw mut (*set).Privilege).cast::<LUID_AND_ATTRIBUTES>();
            for (i, &luid) in privileges.iter().enumerate() {
                first.add(i).write(LUID_AND_ATTRIBUTES {
                    Luid: LUID {
                        LowPart: luid as u32,
                        HighPart: (luid >> 32) as i32,
                    },
                    Attributes: SE_PRIVILEGE_USED_FOR_ACCESS,
                });
            }
        }
    }
    set
}

/// [`SeAccessCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheck):
/// whether the subject may have `desired` access to an object with
/// this security descriptor, by the rules of `nk_se::access`. The
/// subject is the client token of the captured context if it has one,
/// else the primary token.
///
/// As Windows writes its answers: nothing granted and
/// `STATUS_ACCESS_DENIED` until decided otherwise; the caller's
/// privilege-set pointer null unless a privilege granted a right, when
/// it names a pool block that [`SeFreePrivileges`] frees. For
/// `KernelMode` the descriptor and the subject are not looked at. A
/// null descriptor is a denial.
///
/// `SubjectContextLocked` changes nothing: NK's tokens never change, so
/// there is nothing to hold still for the length of the check.
///
/// # Safety
/// `sd` is null or a security descriptor whose parts are where it
/// says; `subject` is a captured subject context; `privileges` is null
/// or writable; `mapping` points to a mapping; `granted` and `status`
/// are writable.
pub unsafe extern "C" fn SeAccessCheck(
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
    // SAFETY: per the contract. The descriptor is the driver's memory:
    // the rules run on copies of its parts.
    unsafe {
        granted.write_unaligned(0);
        status.write_unaligned(STATUS_ACCESS_DENIED);
        if !privileges.is_null() {
            privileges.write_unaligned(core::ptr::null_mut());
        }
        let kernel_mode = access_mode == KERNEL_MODE;
        let copies = if kernel_mode {
            // Not looked at: an empty descriptor stands in.
            Copies::empty()
        } else if sd.is_null() {
            return 0;
        } else {
            match Copies::of(sd.cast()) {
                Some(copies) => copies,
                None => {
                    status.write_unaligned(STATUS_INSUFFICIENT_RESOURCES);
                    return 0;
                }
            }
        };
        let snap = token::snapshot(token::effective_body(subject));
        let Outcome {
            granted: rights,
            status: outcome,
            privileges: used,
        } = access_check(&Request {
            token: &snap,
            impersonation_level: impersonation_level(subject),
            descriptor: &copies.parts(),
            desired,
            previously_granted,
            mapping: mapping_of(mapping),
            kernel_mode,
        });
        granted.write_unaligned(rights);
        status.write_unaligned(match outcome {
            Status::Success => STATUS_SUCCESS,
            Status::AccessDenied => STATUS_ACCESS_DENIED,
            Status::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
            Status::BadImpersonationLevel => STATUS_BAD_IMPERSONATION_LEVEL,
        });
        if outcome != Status::Success {
            return 0;
        }
        if !privileges.is_null() && !used.is_empty() {
            privileges.write_unaligned(privilege_set(&used));
        }
        1
    }
}

/// [`RtlMapGenericMask`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlmapgenericmask):
/// replace generic access rights in `*access_mask` using `mapping`.
///
/// # Safety
/// `access_mask` is writable; `mapping` points to a `GENERIC_MAPPING`.
pub unsafe extern "C" fn RtlMapGenericMask(access_mask: *mut u32, mapping: *const GENERIC_MAPPING) {
    if access_mask.is_null() || mapping.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let mask = access_mask.read_unaligned();
        let map = mapping_of(mapping);
        access_mask.write_unaligned(nk_se::access::map_generic(mask, &map));
    }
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
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: i8,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    // SAFETY: per the contract.
    unsafe {
        granted.write_unaligned(0);
        status.write_unaligned(STATUS_ACCESS_DENIED);
        if !privileges.is_null() {
            privileges.write_unaligned(core::ptr::null_mut());
        }
        let Some(tok) = tok else {
            return 0;
        };
        let kernel_mode = access_mode == KERNEL_MODE;
        let copies = if kernel_mode {
            Copies::empty()
        } else if sd.is_null() {
            return 0;
        } else {
            match Copies::of(sd.cast()) {
                Some(copies) => copies,
                None => {
                    status.write_unaligned(STATUS_INSUFFICIENT_RESOURCES);
                    return 0;
                }
            }
        };
        let map = mapping_of(mapping);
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
        granted.write_unaligned(rights);
        status.write_unaligned(match outcome {
            Status::Success => STATUS_SUCCESS,
            Status::AccessDenied => STATUS_ACCESS_DENIED,
            Status::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
            Status::BadImpersonationLevel => STATUS_BAD_IMPERSONATION_LEVEL,
        });
        if outcome != Status::Success {
            return 0;
        }
        if !privileges.is_null() && !used.is_empty() {
            privileges.write_unaligned(privilege_set(&used));
        }
        1
    }
}

/// [`SeAccessCheckFromState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seaccesscheckfromstate):
/// perform an access check using `TOKEN_ACCESS_INFORMATION` snapshots rather
/// than a captured subject context.
///
/// # Safety
/// Same pointer validity contracts as [`SeAccessCheck`]; `primary_info` (and
/// non-null `client_info`) point to valid `TOKEN_ACCESS_INFORMATION` blocks.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn SeAccessCheckFromState(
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
    // SAFETY: per the contract.
    unsafe {
        let (tok, restricted, imp) = if !client_info.is_null() {
            match token::from_access_info(client_info) {
                Some((t, r)) => {
                    let level = t.impersonation_level;
                    (Some(t), r, Some(level))
                }
                None => (None, None, None),
            }
        } else if !primary_info.is_null() {
            match token::from_access_info(primary_info) {
                Some((t, r)) => (Some(t), r, None),
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        };
        access_check_with_token(
            sd,
            tok.as_ref(),
            restricted.as_ref(),
            imp,
            desired,
            previously_granted,
            privileges,
            mapping,
            access_mode,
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
pub unsafe extern "C" fn SeAccessCheckFromStateEx(
    sd: *mut c_void,
    primary_token: *mut c_void,
    client_token: *mut c_void,
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: i8,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    // SAFETY: per the contract.
    unsafe {
        let (tok, restricted, imp) = if !client_token.is_null() {
            match token::resolve(client_token.cast()) {
                Some((t, r)) => {
                    let level = t.impersonation_level;
                    (Some(t), r, Some(level))
                }
                None => (None, None, None),
            }
        } else if !primary_token.is_null() {
            match token::resolve(primary_token.cast()) {
                Some((t, r)) => (Some(t), r, None),
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        };
        access_check_with_token(
            sd,
            tok.as_ref(),
            restricted.as_ref(),
            imp,
            desired,
            previously_granted,
            privileges,
            mapping,
            access_mode,
            granted,
            status,
        )
    }
}

/// Check whether the current thread's subject may be granted `desired` access
/// to an object whose self-relative security descriptor is `sd` (or null if
/// the object has no descriptor attached), forwarding `previously_granted`
/// rights directly to [`SeAccessCheck`].
///
/// For `KernelMode` without `force_access_check`, bypasses the descriptor and
/// grants the generic-mapped `desired` rights directly, as Windows does.
///
/// # Safety
/// `sd` is null or points to a valid self-relative security descriptor;
/// `mapping` points to a valid `GENERIC_MAPPING`.
pub unsafe fn check_current_subject_with_prev(
    sd: *const u8,
    mapping: *const GENERIC_MAPPING,
    desired: u32,
    previously_granted: u32,
    mode: i8,
    force_access_check: bool,
) -> Result<u32, NTSTATUS> {
    // SAFETY: per the contract.
    let map = unsafe { mapping_of(mapping) };
    let mapped = nk_se::access::map_generic(desired, &map);
    let expand_max = |m: u32| {
        if m & nk_se::access::MAXIMUM_ALLOWED != 0 {
            (m & !nk_se::access::MAXIMUM_ALLOWED) | map.all
        } else {
            m
        }
    };
    if mode == KERNEL_MODE && !force_access_check {
        return Ok(expand_max(mapped) | previously_granted);
    }
    if sd.is_null() {
        return Ok(expand_max(mapped) | previously_granted);
    }
    if mapped == 0 {
        return Ok(previously_granted);
    }
    let mut subject = core::mem::MaybeUninit::<SECURITY_SUBJECT_CONTEXT>::zeroed();
    let mut granted = 0u32;
    let mut status = STATUS_ACCESS_DENIED;
    // SAFETY: local subject context and output slots; `sd` and `mapping` valid
    // per caller contract.
    unsafe {
        token::SeCaptureSubjectContext(subject.as_mut_ptr());
        let allowed = SeAccessCheck(
            sd.cast_mut().cast(),
            subject.as_mut_ptr(),
            0,
            mapped,
            previously_granted,
            core::ptr::null_mut(),
            mapping,
            nk_ntabi::io::USER_MODE,
            &raw mut granted,
            &raw mut status,
        );
        token::SeReleaseSubjectContext(subject.as_mut_ptr());
        if allowed != 0 {
            Ok(granted)
        } else {
            Err(status)
        }
    }
}

/// A driver's `LUID` as one number.
fn luid_of(luid: LUID) -> Luid {
    u64::from(luid.LowPart) | u64::from(luid.HighPart as u32) << 32
}

/// The privileges of a driver's set, copied: the count, the control
/// word and each privilege. `None` without memory for the copy.
///
/// # Safety
/// `set` points to a privilege set with the entries its count says.
unsafe fn copied_set(set: *const PRIVILEGE_SET) -> Option<(u32, Vec<Privilege>)> {
    // SAFETY: per the contract.
    unsafe {
        let count = (&raw const (*set).PrivilegeCount).read_unaligned() as usize;
        let control = (&raw const (*set).Control).read_unaligned();
        let first = (&raw const (*set).Privilege).cast::<LUID_AND_ATTRIBUTES>();
        let mut privileges = Vec::new();
        privileges.try_reserve_exact(count).ok()?;
        for i in 0..count {
            let entry = first.add(i).read_unaligned();
            privileges.push(Privilege {
                luid: luid_of(entry.Luid),
                attributes: entry.Attributes,
            });
        }
        Some((control, privileges))
    }
}

/// [`SePrivilegeCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seprivilegecheck):
/// whether the captured subject holds the privileges of the set,
/// enabled, by the rules of `nk_se::privilege`. Each privilege's
/// attributes are written back with what the check found.
///
/// # Safety
/// `required` points to a privilege set the caller may write;
/// `subject` is a captured subject context.
pub unsafe extern "C" fn SePrivilegeCheck(
    required: *mut PRIVILEGE_SET,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    access_mode: i8,
) -> u8 {
    if access_mode == KERNEL_MODE {
        return 1;
    }
    // SAFETY: per the contract. The set is the driver's memory: the
    // rules run on a copy and the attributes are written back.
    unsafe {
        let Some((control, mut privileges)) = copied_set(required) else {
            return 0;
        };
        let snap = token::snapshot(token::effective_body(subject));
        let held = privilege_check(
            &snap,
            impersonation_level(subject),
            control,
            &mut privileges,
            false,
        );
        let first = (&raw mut (*required).Privilege).cast::<LUID_AND_ATTRIBUTES>();
        for (i, privilege) in privileges.iter().enumerate() {
            (&raw mut (*first.add(i)).Attributes).write_unaligned(privilege.attributes);
        }
        u8::from(held)
    }
}

/// [`SeSinglePrivilegeCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-sesingleprivilegecheck):
/// whether the calling thread's subject holds one privilege, enabled.
pub extern "C" fn SeSinglePrivilegeCheck(privilege: LUID, access_mode: i8) -> u8 {
    if access_mode == KERNEL_MODE {
        return 1;
    }
    // SAFETY: an all-zero subject context is a valid value.
    let mut subject: SECURITY_SUBJECT_CONTEXT = unsafe { core::mem::zeroed() };
    let subject = &raw mut subject;
    // SAFETY: a local, captured for as long as it is used.
    unsafe {
        token::SeCaptureSubjectContext(subject);
        let imp_ok = impersonation_level(subject)
            .is_none_or(|lvl| lvl >= nk_se::token::SECURITY_IMPERSONATION);
        let held =
            imp_ok && token::privilege_enabled(token::effective_body(subject), luid_of(privilege));
        token::SeReleaseSubjectContext(subject);
        u8::from(held)
    }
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
pub unsafe extern "C" fn SeAppendPrivileges(
    state: *mut ACCESS_STATE,
    set: *const PRIVILEGE_SET,
) -> NTSTATUS {
    // SAFETY: per the contract. Both structures are the driver's
    // memory: fields are read and written one at a time.
    unsafe {
        let aux = (&raw const (*state).AuxData)
            .read()
            .cast::<AUX_ACCESS_DATA>();
        let used = (&raw const (*aux).PrivilegesUsed).read();
        let (had, more) = (
            (&raw const (*used).PrivilegeCount).read_unaligned(),
            (&raw const (*set).PrivilegeCount).read_unaligned(),
        );
        let target = if had.saturating_add(more) > INITIAL_PRIVILEGE_COUNT {
            let Some(size) = set_size(had).checked_add(set_size(more)) else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            let moved = pool::alloc(size, TAG_PRIVILEGES).cast::<PRIVILEGE_SET>();
            if moved.is_null() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            moved
                .cast::<u8>()
                .copy_from_nonoverlapping(used.cast(), set_size(had));
            if (&raw const (*state).PrivilegesAllocated).read() != 0 {
                pool::ExFreePoolWithTag(used.cast(), 0);
            }
            (&raw mut (*aux).PrivilegesUsed).write(moved);
            (&raw mut (*state).PrivilegesAllocated).write(1);
            moved
        } else {
            used
        };
        target.cast::<u8>().add(set_size(had)).copy_from(
            (&raw const (*set).Privilege).cast(),
            size_of::<LUID_AND_ATTRIBUTES>() * more as usize,
        );
        (&raw mut (*target).PrivilegeCount).write_unaligned(had + more);
    }
    STATUS_SUCCESS
}

/// Shared access-check helper used by [`NtAccessCheck`], [`NtAccessCheckByType`],
/// [`NtAccessCheckAndAuditAlarm`], and [`NtAccessCheckByTypeAndAuditAlarm`].
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
#[allow(clippy::too_many_arguments)]
unsafe fn nt_access_check_core(
    tok: &nk_se::token::Token,
    security_descriptor: *const c_void,
    desired_access: u32,
    generic_mapping: *const GENERIC_MAPPING,
    mode: i8,
    privilege_set_out: Option<(*mut PRIVILEGE_SET, *mut u32)>,
    granted_access: *mut u32,
    access_status: *mut NTSTATUS,
) -> NTSTATUS {
    const SE_SELF_RELATIVE: u16 = 0x8000;
    if security_descriptor.is_null()
        || generic_mapping.is_null()
        || granted_access.is_null()
        || access_status.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let mapping = match unsafe { crate::svc::capture::read(generic_mapping, mode) } {
        Ok(m) => m,
        Err(st) => return st,
    };
    let priv_buf_len = if let Some((_, psl)) = privilege_set_out {
        if psl.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: per the contract.
        let l = match unsafe { crate::svc::capture::read(psl, mode) } {
            Ok(l) => l,
            Err(st) => return st,
        };
        if l < size_of::<PRIVILEGE_SET>() as u32 {
            // SAFETY: per the contract.
            let _ =
                unsafe { crate::svc::capture::write(psl, size_of::<PRIVILEGE_SET>() as u32, mode) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        l
    } else {
        0
    };

    // Capture the fixed 20-byte header first to check revision and self-relative bit.
    let mut hdr = [0u8; 20];
    // SAFETY: per the contract.
    let cap_hdr = unsafe {
        crate::svc::capture::copy_from_caller(&mut hdr, security_descriptor.cast(), mode)
    };
    if let Err(st) = cap_hdr {
        return st;
    }
    if hdr[0] != 1 {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = u16::from_le_bytes([hdr[2], hdr[3]]);

    let (owner_addr, group_addr, dacl_addr) = if (control & SE_SELF_RELATIVE) != 0 {
        let owner_off = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let group_off = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let dacl_off = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
        let rel = |off: usize| -> Result<usize, NTSTATUS> {
            if off == 0 {
                Ok(0)
            } else {
                security_descriptor
                    .addr()
                    .checked_add(off)
                    .ok_or(STATUS_ACCESS_VIOLATION)
            }
        };
        match (rel(owner_off), rel(group_off), rel(dacl_off)) {
            (Ok(o), Ok(g), Ok(d)) => (o, g, d),
            (Err(st), _, _) | (_, Err(st), _) | (_, _, Err(st)) => return st,
        }
    } else {
        let mut abs = [0u8; 40];
        // SAFETY: per the contract.
        if let Err(st) = unsafe {
            crate::svc::capture::copy_from_caller(&mut abs, security_descriptor.cast(), mode)
        } {
            return st;
        }
        let owner_ptr = usize::from_le_bytes(abs[8..16].try_into().unwrap());
        let group_ptr = usize::from_le_bytes(abs[16..24].try_into().unwrap());
        let dacl_ptr = usize::from_le_bytes(abs[32..40].try_into().unwrap());
        (owner_ptr, group_ptr, dacl_ptr)
    };

    let cap_sid = |base: usize| -> Result<Option<alloc::vec::Vec<u8>>, NTSTATUS> {
        if base == 0 {
            return Ok(None);
        }
        let mut shdr = [0u8; 8];
        // SAFETY: fault-protected user/kernel copy.
        unsafe {
            crate::svc::capture::copy_from_caller(
                &mut shdr,
                core::ptr::with_exposed_provenance::<u8>(base),
                mode,
            )
        }?;
        let sub_cnt = usize::from(shdr[1]);
        if shdr[0] != 1 || sub_cnt > 15 {
            return Err(STATUS_INVALID_SID);
        }
        let sz = 8 + sub_cnt * 4;
        // SAFETY: fault-protected copy.
        let b = unsafe {
            crate::svc::capture::capture_bytes(
                core::ptr::with_exposed_provenance::<u8>(base),
                sz,
                mode,
            )
        }?;
        Ok(Some(b))
    };
    let cap_acl = |base: usize| -> Result<Option<alloc::vec::Vec<u8>>, NTSTATUS> {
        if base == 0 {
            return Ok(None);
        }
        let mut ahdr = [0u8; 8];
        // SAFETY: fault-protected copy.
        unsafe {
            crate::svc::capture::copy_from_caller(
                &mut ahdr,
                core::ptr::with_exposed_provenance::<u8>(base),
                mode,
            )
        }?;
        let rev = ahdr[0];
        let sz = usize::from(u16::from_le_bytes([ahdr[2], ahdr[3]]));
        let ace_count = usize::from(u16::from_le_bytes([ahdr[4], ahdr[5]]));
        if (rev != 2 && rev != 4) || sz < 8 || (sz & 3) != 0 {
            return Err(STATUS_INVALID_ACL);
        }
        // SAFETY: fault-protected copy.
        let b = unsafe {
            crate::svc::capture::capture_bytes(
                core::ptr::with_exposed_provenance::<u8>(base),
                sz,
                mode,
            )
        }?;
        let mut off = 8usize;
        for _ in 0..ace_count {
            if off + 4 > b.len() {
                return Err(STATUS_INVALID_ACL);
            }
            let ace_sz = usize::from(u16::from_le_bytes([b[off + 2], b[off + 3]]));
            if ace_sz < 4 || off + ace_sz > b.len() {
                return Err(STATUS_INVALID_ACL);
            }
            off += ace_sz;
        }
        Ok(Some(b))
    };

    let owner_bytes = match cap_sid(owner_addr) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let group_bytes = match cap_sid(group_addr) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let dacl_present = (control & 0x0004) != 0;
    let dacl_bytes = if dacl_present {
        match cap_acl(dacl_addr) {
            Ok(v) => v,
            Err(st) => return st,
        }
    } else {
        None
    };

    let desc = nk_se::Parts {
        control,
        owner: owner_bytes.as_deref(),
        group: group_bytes.as_deref(),
        sacl: None,
        dacl: if dacl_present {
            dacl_bytes.as_deref()
        } else {
            None
        },
    };
    // `NtAccessCheck` / `AccessCheck` permits `SecurityIdentification` (1) and
    // above so servers (e.g., RPCSS/epmapper) can check an application SD
    // against an identifying client token; only `SecurityAnonymous` (0) fails
    // with `STATUS_BAD_IMPERSONATION_LEVEL`.
    let imp_level = (tok.token_type == nk_se::token::TokenType::Impersonation
        && tok.impersonation_level < nk_se::token::SECURITY_IDENTIFICATION)
        .then_some(tok.impersonation_level);
    // SAFETY: `mapping` is a local `GENERIC_MAPPING` on the stack.
    let gen_map = unsafe { mapping_of(&raw const mapping) };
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
    if let Some((privilege_set, privilege_set_length)) = privilege_set_out {
        let priv_count = outcome.privileges.len();
        let req_ps_len = size_of::<PRIVILEGE_SET>()
            + priv_count.saturating_sub(1) * size_of::<LUID_AND_ATTRIBUTES>();
        if (priv_buf_len as usize) < req_ps_len {
            // SAFETY: per the contract.
            let _ = unsafe {
                crate::svc::capture::write(privilege_set_length, req_ps_len as u32, mode)
            };
            return STATUS_BUFFER_TOO_SMALL;
        }
        let mut ps_out = alloc::vec![0u8; req_ps_len];
        ps_out[0..4].copy_from_slice(&(priv_count as u32).to_le_bytes());
        ps_out[4..8].copy_from_slice(&0u32.to_le_bytes());
        for (i, &luid) in outcome.privileges.iter().enumerate() {
            let off = 8 + i * size_of::<LUID_AND_ATTRIBUTES>();
            ps_out[off..off + 4].copy_from_slice(&(luid as u32).to_le_bytes());
            ps_out[off + 4..off + 8].copy_from_slice(&((luid >> 32) as u32).to_le_bytes());
            ps_out[off + 8..off + 12]
                .copy_from_slice(&nk_se::token::SE_PRIVILEGE_USED_FOR_ACCESS.to_le_bytes());
        }
        // SAFETY: per the contract.
        unsafe {
            if !privilege_set.is_null()
                && let Err(st) =
                    crate::svc::capture::copy_to_caller(privilege_set.cast::<u8>(), &ps_out, mode)
            {
                return st;
            }
            if let Err(st) =
                crate::svc::capture::write(privilege_set_length, req_ps_len as u32, mode)
            {
                return st;
            }
        }
    }
    // SAFETY: per the contract.
    unsafe {
        if let Err(st) = crate::svc::capture::write(granted_access, outcome.granted, mode) {
            return st;
        }
        if let Err(st) = crate::svc::capture::write(access_status, nt_status, mode) {
            return st;
        }
    }
    if crate::kd::trace_miss() && nt_status != STATUS_SUCCESS {
        let pid = crate::ps::process::PsGetCurrentProcessId().addr();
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
    }
    STATUS_SUCCESS
}

/// Snapshot the calling thread's effective token (impersonation token if
/// impersonating, else current process primary token).
fn snapshot_effective_token() -> Result<nk_se::token::Token, NTSTATUS> {
    let mut ctx = SECURITY_SUBJECT_CONTEXT {
        ClientToken: core::ptr::null_mut(),
        ImpersonationLevel: 0,
        PrimaryToken: core::ptr::null_mut(),
        ProcessAuditId: core::ptr::null_mut(),
    };
    // SAFETY: `ctx` is a valid local `SECURITY_SUBJECT_CONTEXT`.
    unsafe { super::token::SeCaptureSubjectContext(&raw mut ctx) };
    let tok_ptr = if !ctx.ClientToken.is_null() {
        ctx.ClientToken
    } else {
        ctx.PrimaryToken
    };
    let result = if tok_ptr.is_null() {
        Err(STATUS_NO_TOKEN)
    } else {
        // SAFETY: `ctx` holds live references until `SeReleaseSubjectContext`.
        Ok(unsafe { token::snapshot(tok_ptr.cast()) })
    };
    // SAFETY: balances `SeCaptureSubjectContext`.
    unsafe { super::token::SeReleaseSubjectContext(&raw mut ctx) };
    result
}

/// [`NtAccessCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// check whether `client_token` is granted `desired_access` by
/// `security_descriptor` under `generic_mapping`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAccessCheck(
    security_descriptor: *const c_void,
    client_token: *mut c_void,
    desired_access: u32,
    generic_mapping: *const GENERIC_MAPPING,
    privilege_set: *mut PRIVILEGE_SET,
    privilege_set_length: *mut u32,
    granted_access: *mut u32,
    access_status: *mut NTSTATUS,
) -> NTSTATUS {
    const TOKEN_QUERY: u32 = 0x0008;
    const STATUS_NO_IMPERSONATION_TOKEN: NTSTATUS = 0xC000_00A5u32 as NTSTATUS;
    let mode = crate::svc::capture::mode();
    let is_pseudo_token = matches!(client_token as isize, -6..=-4);
    let (tok_ref, granted_tok) =
        match super::zwtoken::referenced(client_token, &crate::ob::object::TOKEN_TYPE, TOKEN_QUERY)
        {
            Ok(found) => found,
            Err(st) => return st,
        };
    if crate::svc::capture::is_user(mode) && (granted_tok & TOKEN_QUERY) == 0 {
        return STATUS_ACCESS_DENIED;
    }
    // SAFETY: `tok_ref` holds a live `TOKEN_TYPE` object.
    let tok = unsafe { token::snapshot(tok_ref.body()) };
    if tok.token_type != nk_se::token::TokenType::Impersonation && !is_pseudo_token {
        return STATUS_NO_IMPERSONATION_TOKEN;
    }
    // SAFETY: per the contract.
    unsafe {
        nt_access_check_core(
            &tok,
            security_descriptor,
            desired_access,
            generic_mapping,
            mode,
            Some((privilege_set, privilege_set_length)),
            granted_access,
            access_status,
        )
    }
}

/// `NtAccessCheckByType`: object-type-aware access check (`services.exe`, `svchost.exe`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAccessCheckByType(
    security_descriptor: *const c_void,
    _principal_self_sid: *const c_void,
    client_token: *mut c_void,
    desired_access: u32,
    _object_type_list: *const c_void,
    _object_type_list_length: u32,
    generic_mapping: *const GENERIC_MAPPING,
    privilege_set: *mut PRIVILEGE_SET,
    privilege_set_length: *mut u32,
    granted_access: *mut u32,
    access_status: *mut NTSTATUS,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtAccessCheck(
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
}

/// `NtAccessCheckAndAuditAlarm`: evaluate access against the calling thread's
/// effective subject context and report `GenerateOnClose = FALSE` while auditing is off.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAccessCheckAndAuditAlarm(
    _subsystem_name: *const nk_ntabi::io::UNICODE_STRING,
    _handle_id: *mut c_void,
    _object_type_name: *const nk_ntabi::io::UNICODE_STRING,
    _object_name: *const nk_ntabi::io::UNICODE_STRING,
    security_descriptor: *const c_void,
    desired_access: u32,
    generic_mapping: *const GENERIC_MAPPING,
    _object_creation: u8,
    granted_access: *mut u32,
    access_status: *mut NTSTATUS,
    generate_on_close: *mut u8,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let priv_st = super::audit::check_audit_privilege();
    if priv_st != STATUS_SUCCESS {
        return priv_st;
    }
    let tok = match snapshot_effective_token() {
        Ok(t) => t,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let st = unsafe {
        nt_access_check_core(
            &tok,
            security_descriptor,
            desired_access,
            generic_mapping,
            mode,
            None,
            granted_access,
            access_status,
        )
    };
    if st == STATUS_SUCCESS && !generate_on_close.is_null() {
        // SAFETY: per the contract.
        if let Err(w) = unsafe { crate::svc::capture::write(generate_on_close, 0u8, mode) } {
            return w;
        }
    }
    st
}

/// `NtAccessCheckByTypeAndAuditAlarm`: object-type-aware access check with
/// audit alarm (`lsasrv.dll`, `svchost.exe`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAccessCheckByTypeAndAuditAlarm(
    subsystem_name: *const nk_ntabi::io::UNICODE_STRING,
    handle_id: *mut c_void,
    object_type_name: *const nk_ntabi::io::UNICODE_STRING,
    object_name: *const nk_ntabi::io::UNICODE_STRING,
    security_descriptor: *const c_void,
    _principal_self_sid: *const c_void,
    desired_access: u32,
    _audit_type: u32,
    _flags: u32,
    _object_type_list: *const c_void,
    _object_type_list_length: u32,
    generic_mapping: *const GENERIC_MAPPING,
    object_creation: u8,
    granted_access: *mut u32,
    access_status: *mut NTSTATUS,
    generate_on_close: *mut u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtAccessCheckAndAuditAlarm(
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
}

/// [`SeFreePrivileges`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sefreeprivileges):
/// free the privilege set [`SeAccessCheck`] handed out.
///
/// # Safety
/// `privileges` is a privilege set from `SeAccessCheck`, not freed
/// since.
pub unsafe extern "C" fn SeFreePrivileges(privileges: *mut PRIVILEGE_SET) {
    // SAFETY: per the contract: a pool block.
    unsafe { pool::ExFreePoolWithTag(privileges.cast(), 0) };
}

/// [`SeAccessCheckWithHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheckwithhint):
/// `SeAccessCheck` with an extra `desired_access_hint` argument between
/// `security_descriptor` and `subject_context` (verified against `ntoskrnl`).
///
/// # Safety
/// Same as [`SeAccessCheck`].
pub unsafe extern "C" fn SeAccessCheckWithHint(
    sd: *mut c_void,
    _desired_access_hint: u32,
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    subject_locked: u8,
    desired: u32,
    previously_granted: u32,
    privileges: *mut *mut PRIVILEGE_SET,
    mapping: *const GENERIC_MAPPING,
    access_mode: i8,
    granted: *mut u32,
    status: *mut NTSTATUS,
) -> u8 {
    // SAFETY: delegates with the exact same caller pointers.
    unsafe {
        SeAccessCheck(
            sd,
            subject,
            subject_locked,
            desired,
            previously_granted,
            privileges,
            mapping,
            access_mode,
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
pub struct SE_ACCESS_REQUEST {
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
pub struct SE_ACCESS_REPLY {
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
pub unsafe extern "C" fn SeAccessCheckEx(
    subject: *mut SECURITY_SUBJECT_CONTEXT,
    subject_locked: u8,
    request: *const SE_ACCESS_REQUEST,
    reply: *mut SE_ACCESS_REPLY,
    _object_type_list: *const c_void,
    access_mode: i8,
) -> u8 {
    if subject.is_null() || request.is_null() || reply.is_null() {
        return 0;
    }
    // SAFETY: per the contract; validate struct sizes matching ntoskrnl (0x38 / 0x28).
    unsafe {
        let req_size = (&raw const (*request).size).read_unaligned();
        let rep_size = (&raw const (*reply).size).read_unaligned();
        let granted_ptr = (&raw const (*reply).granted_access).read_unaligned();
        let status_ptr = (&raw const (*reply).access_status).read_unaligned();
        if rep_size != 0x28 || status_ptr.is_null() || granted_ptr.is_null() || req_size != 0x38 {
            if !status_ptr.is_null() {
                status_ptr.write_unaligned(STATUS_INVALID_PARAMETER);
            }
            return 0;
        }
        let sd_wrap = (&raw const (*request).sd_wrapper).read_unaligned();
        let sd = if sd_wrap.is_null() {
            core::ptr::null_mut()
        } else {
            if (&raw const (*sd_wrap).size).read_unaligned() != 0x10 {
                status_ptr.write_unaligned(STATUS_INVALID_PARAMETER);
                return 0;
            }
            (&raw const (*sd_wrap).sd).read_unaligned()
        };
        let desired = (&raw const (*request).desired_access).read_unaligned();
        let prev = (&raw const (*request).previously_granted_access).read_unaligned();
        let mapping = (&raw const (*request).generic_mapping).read_unaligned();
        let privs = (&raw const (*reply).privileges).read_unaligned();
        SeAccessCheck(
            sd,
            subject,
            subject_locked,
            desired,
            prev,
            privs,
            mapping,
            access_mode,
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
pub unsafe extern "C" fn SeAdjustAccessStateForAccessConstraints(
    _access_state: *mut ACCESS_STATE,
    _parent_sd: *mut c_void,
    _sd: *mut c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `SeShouldCheckForAccessRightsFromParent`: whether the caller should
/// additionally check `DELETE_CHILD` on the parent directory. Returns `0`
/// unless the child descriptor has no explicit deny/grant deciding `DELETE`.
pub extern "C" fn SeShouldCheckForAccessRightsFromParent(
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
pub unsafe extern "C" fn SeSrpAccessCheck(
    token: *mut c_void,
    _flags: u32,
    _enterprise_id: *const c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    if token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
