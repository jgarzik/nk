//! Auditing: off.
//!
//! NK keeps no audit policy and has nobody to send an audit to (no
//! LSA). That is a configuration Windows has too, with every audit
//! category off, and the routines here do what the pinned kernel's do
//! then: decide that nothing is to be audited, and say so where a
//! driver looks.

use core::ffi::c_void;
use nk_ntabi::io::{KERNEL_MODE, UNICODE_STRING};
use nk_ntabi::se::{
    ACCESS_STATE, AUX_ACCESS_DATA, SE_ADT_PARAMETER_ARRAY, SE_MAX_AUDIT_PARAMETERS,
};
use nk_ntabi::status::{NTSTATUS, NtResult, NtSuccess, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// [`SeOpenObjectAuditAlarm`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seopenobjectauditalarm):
/// audit the opening of an object, if that is to be audited. It is
/// not. What Windows writes on that path, and nothing else:
///
/// - for `KernelMode`, nothing at all;
/// - otherwise the access state's `GenerateAudit` is cleared, and,
///   when a security descriptor is given, the auxiliary data's
///   `GenerateStagingEvents`.
///
/// `*GenerateOnClose` is written only when an audit is generated, so
/// here it is left as the caller had it.
///
/// # Safety
/// `access_state` is an access state from `SeCreateAccessState`.
pub(crate) unsafe extern "C" fn SeOpenObjectAuditAlarm(
    _object_type_name: *const UNICODE_STRING,
    _object: *mut c_void,
    _absolute_object_name: *const UNICODE_STRING,
    security_descriptor: *mut c_void,
    access_state: *mut ACCESS_STATE,
    _object_created: u8,
    _access_granted: u8,
    access_mode: i8,
    _generate_on_close: *mut u8,
) {
    if access_mode == KERNEL_MODE {
        return;
    }
    if !security_descriptor.is_null() {
        // SAFETY: caller guarantees `access_state` is a valid, aligned `ACCESS_STATE`.
        let aux = unsafe { (*access_state).AuxData }.cast::<AUX_ACCESS_DATA>();
        // SAFETY: caller guarantees `access_state.AuxData` points to writable `AUX_ACCESS_DATA`.
        unsafe { (*aux).GenerateStagingEvents = 0 };
    }
    // SAFETY: caller guarantees `access_state` is a valid, writable `ACCESS_STATE`.
    unsafe { (*access_state).GenerateAudit = 0 };
}

/// `SeOpenObjectAuditAlarmWithTransaction`: transactional variant of
/// [`SeOpenObjectAuditAlarm`].
///
/// # Safety
/// Same as [`SeOpenObjectAuditAlarm`].
pub(crate) unsafe extern "C" fn SeOpenObjectAuditAlarmWithTransaction(
    object_type_name: *const UNICODE_STRING,
    object: *mut c_void,
    absolute_object_name: *const UNICODE_STRING,
    security_descriptor: *mut c_void,
    access_state: *mut ACCESS_STATE,
    object_created: u8,
    access_granted: u8,
    access_mode: i8,
    _transaction_id: *const c_void,
    generate_on_close: *mut u8,
) {
    // SAFETY: delegates to `SeOpenObjectAuditAlarm`.
    unsafe {
        SeOpenObjectAuditAlarm(
            object_type_name,
            object,
            absolute_object_name,
            security_descriptor,
            access_state,
            object_created,
            access_granted,
            access_mode,
            generate_on_close,
        );
    }
}

/// `SeOpenObjectForDeleteAuditAlarm`: delete-intent variant of
/// [`SeOpenObjectAuditAlarm`].
///
/// # Safety
/// Same as [`SeOpenObjectAuditAlarm`].
pub(crate) unsafe extern "C" fn SeOpenObjectForDeleteAuditAlarm(
    object_type_name: *const UNICODE_STRING,
    object: *mut c_void,
    absolute_object_name: *const UNICODE_STRING,
    security_descriptor: *mut c_void,
    access_state: *mut ACCESS_STATE,
    object_created: u8,
    access_granted: u8,
    access_mode: i8,
    generate_on_close: *mut u8,
) {
    // SAFETY: delegates to `SeOpenObjectAuditAlarm`.
    unsafe {
        SeOpenObjectAuditAlarm(
            object_type_name,
            object,
            absolute_object_name,
            security_descriptor,
            access_state,
            object_created,
            access_granted,
            access_mode,
            generate_on_close,
        );
    }
}

/// `SeOpenObjectForDeleteAuditAlarmWithTransaction`: transactional delete-intent
/// variant of [`SeOpenObjectAuditAlarm`].
///
/// # Safety
/// Same as [`SeOpenObjectAuditAlarm`].
pub(crate) unsafe extern "C" fn SeOpenObjectForDeleteAuditAlarmWithTransaction(
    object_type_name: *const UNICODE_STRING,
    object: *mut c_void,
    absolute_object_name: *const UNICODE_STRING,
    security_descriptor: *mut c_void,
    access_state: *mut ACCESS_STATE,
    object_created: u8,
    access_granted: u8,
    access_mode: i8,
    _transaction_id: *const c_void,
    generate_on_close: *mut u8,
) {
    // SAFETY: delegates to `SeOpenObjectAuditAlarm`.
    unsafe {
        SeOpenObjectAuditAlarm(
            object_type_name,
            object,
            absolute_object_name,
            security_descriptor,
            access_state,
            object_created,
            access_granted,
            access_mode,
            generate_on_close,
        );
    }
}

/// `SeDeleteObjectAuditAlarm`: no-op while auditing is off.
pub(crate) extern "C" fn SeDeleteObjectAuditAlarm(_object: *mut c_void, _handle: *mut c_void) {}

/// `SeDeleteObjectAuditAlarmWithTransaction`: no-op while auditing is off.
pub(crate) extern "C" fn SeDeleteObjectAuditAlarmWithTransaction(
    _object: *mut c_void,
    _handle: *mut c_void,
    _transaction_id: *const c_void,
) {
}

/// `SeAuditHardLinkCreation`: no-op while auditing is off.
pub(crate) extern "C" fn SeAuditHardLinkCreation(
    _file_name: *const UNICODE_STRING,
    _link_name: *const UNICODE_STRING,
    _b_success: u8,
) {
}

/// `SeAuditHardLinkCreationWithTransaction`: no-op while auditing is off.
pub(crate) extern "C" fn SeAuditHardLinkCreationWithTransaction(
    _file_name: *const UNICODE_STRING,
    _link_name: *const UNICODE_STRING,
    _b_success: u8,
    _transaction_id: *const c_void,
) {
}

/// `SeAuditTransactionStateChange`: no-op while auditing is off.
pub(crate) extern "C" fn SeAuditTransactionStateChange(
    _transaction_id: *const c_void,
    _resource_manager_id: *const c_void,
    _new_transaction_state: u32,
) {
}

/// `SeAuditingAnyFileEventsWithContextEx`: auditing is off (`0`), and clears
/// `*audit_staging_events` when provided.
///
/// # Safety
/// `audit_staging_events` is null or writable.
pub(crate) unsafe extern "C" fn SeAuditingAnyFileEventsWithContextEx(
    _security_descriptor: *mut c_void,
    _subject_context: *mut c_void,
    audit_staging_events: *mut u8,
) -> u8 {
    if !audit_staging_events.is_null() {
        // SAFETY: per the contract.
        unsafe { audit_staging_events.write_unaligned(0) };
    }
    0
}

/// `SeAuditingFileEventsWithContextEx`: auditing is off (`0`), and clears
/// `*audit_staging_events` when provided.
///
/// # Safety
/// `audit_staging_events` is null or writable.
pub(crate) unsafe extern "C" fn SeAuditingFileEventsWithContextEx(
    _access_granted: u8,
    _security_descriptor: *mut c_void,
    _subject_context: *mut c_void,
    audit_staging_events: *mut u8,
) -> u8 {
    if !audit_staging_events.is_null() {
        // SAFETY: per the contract.
        unsafe { audit_staging_events.write_unaligned(0) };
    }
    0
}

/// `SeAuditingHardLinkEventsWithContext`: auditing is off (`0`).
pub(crate) extern "C" fn SeAuditingHardLinkEventsWithContext(
    _access_granted: u8,
    _security_descriptor: *mut c_void,
    _subject_context: *mut c_void,
) -> u8 {
    0
}

/// [`SeOpenObjectAuditAlarmForNonObObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seopenobjectauditalarmfornonobobject):
/// non-Object-Manager variant of [`SeOpenObjectAuditAlarm`]. Under NK's
/// auditing-off configuration it behaves identically to `SeOpenObjectAuditAlarm`.
///
/// # Safety
/// Same as [`SeOpenObjectAuditAlarm`].
pub(crate) unsafe extern "C" fn SeOpenObjectAuditAlarmForNonObObject(
    object_type_name: *const UNICODE_STRING,
    object: *mut c_void,
    absolute_object_name: *const UNICODE_STRING,
    security_descriptor: *mut c_void,
    access_state: *mut ACCESS_STATE,
    object_created: u8,
    access_granted: u8,
    access_mode: i8,
    generate_on_close: *mut u8,
) {
    // SAFETY: delegates to `SeOpenObjectAuditAlarm`.
    unsafe {
        SeOpenObjectAuditAlarm(
            object_type_name,
            object,
            absolute_object_name,
            security_descriptor,
            access_state,
            object_created,
            access_granted,
            access_mode,
            generate_on_close,
        );
    }
}

/// `SeAuditFipsCryptoSelftests`: audit a FIPS cryptographic self-test outcome
/// (`cng.sys`). No-op while auditing is off.
pub(crate) extern "C" fn SeAuditFipsCryptoSelftests(_success: u8) {}

/// [`SeSetAuditParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-sesetauditparameter):
/// populate slot `index` of a caller-allocated [`SE_ADT_PARAMETER_ARRAY`] with
/// parameter `param_type` and `data`, advancing `ParameterCount` if needed.
///
/// # Safety
/// `audit_parameters` points to a writable `SE_ADT_PARAMETER_ARRAY`; `data` is
/// null or points to a readable value matching `param_type`.
pub(crate) unsafe extern "C" fn SeSetAuditParameter(
    audit_parameters: *mut SE_ADT_PARAMETER_ARRAY,
    param_type: u32,
    index: u32,
    data: *mut c_void,
) -> NTSTATUS {
    const SE_ADT_PARM_TYPE_NONE: u32 = 0;
    const SE_ADT_PARM_TYPE_STRING: u32 = 1;
    const SE_ADT_PARM_TYPE_FILE_SPEC: u32 = 2;
    const SE_ADT_PARM_TYPE_ULONG: u32 = 3;
    const SE_ADT_PARM_TYPE_SID: u32 = 4;
    const SE_ADT_PARM_TYPE_LOGON_ID: u32 = 5;
    const SE_ADT_PARM_TYPE_NO_LOGON_ID: u32 = 6;
    const SE_ADT_PARM_TYPE_ACCESS_MASK: u32 = 7;
    const SE_ADT_PARM_TYPE_HEX_ULONG: u32 = 10;
    const SE_ADT_PARM_TYPE_PTR: u32 = 11;
    const SE_ADT_PARM_TYPE_TIME: u32 = 12;
    const SE_ADT_PARM_TYPE_GUID: u32 = 13;
    const SE_ADT_PARM_TYPE_LUID: u32 = 14;
    const SE_ADT_PARM_TYPE_HEX_INT64: u32 = 15;
    const SE_ADT_PARM_TYPE_NO_UAC: u32 = 20;
    const SE_ADT_PARM_TYPE_MESSAGE: u32 = 21;
    const SE_ADT_PARM_TYPE_ULONG_NO_CONV: u32 = 27;

    if audit_parameters.is_null() || (index as usize) >= SE_MAX_AUDIT_PARAMETERS {
        return STATUS_INVALID_PARAMETER;
    }

    let (len, d0, d1, addr): (u32, usize, usize, *mut c_void) = match param_type {
        SE_ADT_PARM_TYPE_NONE | SE_ADT_PARM_TYPE_NO_LOGON_ID | SE_ADT_PARM_TYPE_NO_UAC => {
            (0, 0, 0, core::ptr::null_mut())
        }
        SE_ADT_PARM_TYPE_STRING | SE_ADT_PARM_TYPE_FILE_SPEC => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller passed a `PUNICODE_STRING`.
            let us = unsafe { data.cast::<UNICODE_STRING>().read_unaligned() };
            let total = core::mem::size_of::<UNICODE_STRING>() as u32 + u32::from(us.Length);
            (total, 0, 0, data)
        }
        SE_ADT_PARM_TYPE_ULONG
        | SE_ADT_PARM_TYPE_ACCESS_MASK
        | SE_ADT_PARM_TYPE_HEX_ULONG
        | SE_ADT_PARM_TYPE_MESSAGE
        | SE_ADT_PARM_TYPE_ULONG_NO_CONV => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller passed a `PULONG` / `PACCESS_MASK`.
            let val = unsafe { data.cast::<u32>().read_unaligned() };
            (4, val as usize, 0, core::ptr::null_mut())
        }
        SE_ADT_PARM_TYPE_PTR => (core::mem::size_of::<usize>() as u32, data.addr(), 0, data),
        SE_ADT_PARM_TYPE_LOGON_ID | SE_ADT_PARM_TYPE_LUID => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller passed a `PLUID` (8 bytes).
            let val = unsafe { data.cast::<u64>().read_unaligned() };
            (8, val as usize, 0, core::ptr::null_mut())
        }
        SE_ADT_PARM_TYPE_TIME | SE_ADT_PARM_TYPE_HEX_INT64 => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller passed an 8-byte integer pointer.
            let val = unsafe { data.cast::<u64>().read_unaligned() };
            (8, val as usize, 0, core::ptr::null_mut())
        }
        SE_ADT_PARM_TYPE_SID => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller passed a `PSID`.
            let sid_len = unsafe { super::RtlLengthSid(data.cast()) };
            if sid_len == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            (sid_len, 0, 0, data)
        }
        SE_ADT_PARM_TYPE_GUID => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            (16, 0, 0, data)
        }
        _ => (0, data.addr(), 0, data),
    };

    let entry_ptr = audit_parameters
        .wrapping_byte_add(
            core::mem::offset_of!(SE_ADT_PARAMETER_ARRAY, Parameters)
                + (index as usize)
                    * core::mem::size_of::<nk_ntabi::se::SE_ADT_PARAMETER_ARRAY_ENTRY>(),
        )
        .cast::<nk_ntabi::se::SE_ADT_PARAMETER_ARRAY_ENTRY>();
    // SAFETY: `audit_parameters` is non-null and `index < SE_MAX_AUDIT_PARAMETERS`.
    unsafe {
        entry_ptr.write_unaligned(nk_ntabi::se::SE_ADT_PARAMETER_ARRAY_ENTRY {
            Type: param_type,
            Length: len,
            Data: [d0, d1],
            Address: addr,
        });
    }
    let count_ptr = audit_parameters
        .wrapping_byte_add(core::mem::offset_of!(
            SE_ADT_PARAMETER_ARRAY,
            ParameterCount
        ))
        .cast::<u32>();
    // SAFETY: `audit_parameters` is non-null and readable for `ParameterCount`.
    let cur = unsafe { count_ptr.read_unaligned() };
    if index + 1 > cur {
        // SAFETY: `audit_parameters` is non-null and writable for `ParameterCount`.
        unsafe { count_ptr.write_unaligned(index + 1) };
    }
    STATUS_SUCCESS
}

/// [`SeReportSecurityEventWithSubCategory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-sereportsecurityeventwithsubcategory):
/// report a security audit event with an explicit audit subcategory (`cng.sys`,
/// `netio.sys`, `tcpip.sys`). Validates required pointers; succeeds without
/// emitting an LSA record while auditing is off.
///
/// # Safety
/// `source_name` and `audit_parameters` are null or point to readable structs.
pub(crate) unsafe extern "C" fn SeReportSecurityEventWithSubCategory(
    _flags: u32,
    source_name: *const UNICODE_STRING,
    _user_sid: *const u8,
    audit_parameters: *const SE_ADT_PARAMETER_ARRAY,
    _audit_subcategory_id: u32,
) -> NTSTATUS {
    if source_name.is_null() || audit_parameters.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// [`SeAuditingFileEventsWithContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seauditingfileeventswithcontext):
/// whether file-access audit events are being generated (`fbwf.sys`, `wimfsf.sys`).
/// Auditing is off in NK (`0` = `FALSE`); parameters are unused while no audit policy is active.
pub(crate) extern "C" fn SeAuditingFileEventsWithContext(
    _access_granted: u8,
    _security_descriptor: *const c_void,
    _subject_security_context: *const c_void,
) -> u8 {
    0
}

/// Check `SeAuditPrivilege` on the calling process's **primary** token for
/// user-mode audit-alarm system services.
///
/// On Windows (`SepAccessCheckAndAuditAlarm` / `Nt*AuditAlarm`), the server
/// calls these services while impersonating an unprivileged client, so the
/// kernel checks `SeAuditPrivilege` against the server process's primary token
/// rather than the client's impersonation token.
pub(super) fn check_audit_privilege(
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<(), NTSTATUS> {
    if rq.is_user() {
        let held = crate::process::process::CurrentProcess::get()
            .and_then(|p| p.primary_token())
            .is_some_and(|tok| tok.privilege_enabled(nk_security::token::SE_AUDIT_PRIVILEGE));
        if !held {
            return Err(nk_ntabi::status::STATUS_PRIVILEGE_NOT_HELD);
        }
    }
    Ok(())
}

/// `NtCloseObjectAuditAlarm`: emit a close-object audit alarm if auditing is
/// active. Checks `SeAuditPrivilege` in user mode; succeeds as a no-op while
/// auditing is off.
pub(crate) fn close_object_audit_alarm(
    rq: &crate::syscall::capture::Requestor<'_>,
    subsystem_name: crate::syscall::capture::Unsupported,
    handle_id: crate::syscall::capture::UserVa,
    _generate_on_close: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; close-object alarm is a no-op");
    handle_id.ignore("audit logging is disabled; close-object alarm is a no-op");
    check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtDeleteObjectAuditAlarm`: emit a delete-object audit alarm if auditing is
/// active. Checks `SeAuditPrivilege` in user mode; succeeds as a no-op while
/// auditing is off.
pub(crate) fn delete_object_audit_alarm(
    rq: &crate::syscall::capture::Requestor<'_>,
    subsystem_name: crate::syscall::capture::Unsupported,
    handle_id: crate::syscall::capture::UserVa,
    _generate_on_close: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; delete-object alarm is a no-op");
    handle_id.ignore("audit logging is disabled; delete-object alarm is a no-op");
    check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtPrivilegeObjectAuditAlarm`: emit a privilege-use-on-object audit alarm.
/// Checks `SeAuditPrivilege` in user mode; succeeds as a no-op while auditing is off.
pub(crate) fn privilege_object_audit_alarm(
    rq: &crate::syscall::capture::Requestor<'_>,
    subsystem_name: crate::syscall::capture::Unsupported,
    handle_id: crate::syscall::capture::UserVa,
    _client_token: nk_ntabi::ob::Handle,
    _desired_access: u32,
    privileges: crate::syscall::capture::Unsupported,
    _access_granted: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; privilege-object alarm is a no-op");
    handle_id.ignore("audit logging is disabled; privilege-object alarm is a no-op");
    privileges.ignore("audit logging is disabled; privilege-object alarm is a no-op");
    check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtPrivilegedServiceAuditAlarm`: emit a privileged-service audit alarm.
/// Checks `SeAuditPrivilege` in user mode; succeeds as a no-op while auditing is off.
pub(crate) fn privileged_service_audit_alarm(
    rq: &crate::syscall::capture::Requestor<'_>,
    subsystem_name: crate::syscall::capture::Unsupported,
    service_name: crate::syscall::capture::Unsupported,
    _client_token: nk_ntabi::ob::Handle,
    privileges: crate::syscall::capture::Unsupported,
    _access_granted: u8,
) -> NtResult {
    subsystem_name.ignore("audit logging is disabled; privileged-service alarm is a no-op");
    service_name.ignore("audit logging is disabled; privileged-service alarm is a no-op");
    privileges.ignore("audit logging is disabled; privileged-service alarm is a no-op");
    check_audit_privilege(rq)?;
    Ok(NtSuccess::SUCCESS)
}
