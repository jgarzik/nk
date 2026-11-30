//! Auditing: off.
//!
//! NK keeps no audit policy and has nobody to send an audit to (no
//! LSA). That is a configuration Windows has too, with every audit
//! category off, and the routines here do what the pinned kernel's do
//! then: decide that nothing is to be audited, and say so where a
//! driver looks.

use core::ffi::c_void;
use nk_ntabi::io::{KERNEL_MODE, UNICODE_STRING};
use nk_ntabi::se::{ACCESS_STATE, AUX_ACCESS_DATA};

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
pub unsafe extern "C" fn SeOpenObjectAuditAlarm(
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
    // SAFETY: per the contract: the state points to its auxiliary
    // data. Both are the driver's memory, written field by field.
    unsafe {
        if !security_descriptor.is_null() {
            let aux = (&raw const (*access_state).AuxData)
                .read()
                .cast::<AUX_ACCESS_DATA>();
            (&raw mut (*aux).GenerateStagingEvents).write(0);
        }
        (&raw mut (*access_state).GenerateAudit).write(0);
    }
}

/// `SeOpenObjectAuditAlarmWithTransaction`: transactional variant of
/// [`SeOpenObjectAuditAlarm`].
///
/// # Safety
/// Same as [`SeOpenObjectAuditAlarm`].
pub unsafe extern "C" fn SeOpenObjectAuditAlarmWithTransaction(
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
pub unsafe extern "C" fn SeOpenObjectForDeleteAuditAlarm(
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
pub unsafe extern "C" fn SeOpenObjectForDeleteAuditAlarmWithTransaction(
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
pub extern "C" fn SeDeleteObjectAuditAlarm(_object: *mut c_void, _handle: *mut c_void) {}

/// `SeDeleteObjectAuditAlarmWithTransaction`: no-op while auditing is off.
pub extern "C" fn SeDeleteObjectAuditAlarmWithTransaction(
    _object: *mut c_void,
    _handle: *mut c_void,
    _transaction_id: *const c_void,
) {
}

/// `SeAuditHardLinkCreation`: no-op while auditing is off.
pub extern "C" fn SeAuditHardLinkCreation(
    _file_name: *const UNICODE_STRING,
    _link_name: *const UNICODE_STRING,
    _b_success: u8,
) {
}

/// `SeAuditHardLinkCreationWithTransaction`: no-op while auditing is off.
pub extern "C" fn SeAuditHardLinkCreationWithTransaction(
    _file_name: *const UNICODE_STRING,
    _link_name: *const UNICODE_STRING,
    _b_success: u8,
    _transaction_id: *const c_void,
) {
}

/// `SeAuditTransactionStateChange`: no-op while auditing is off.
pub extern "C" fn SeAuditTransactionStateChange(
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
pub unsafe extern "C" fn SeAuditingAnyFileEventsWithContextEx(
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
pub unsafe extern "C" fn SeAuditingFileEventsWithContextEx(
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
pub extern "C" fn SeAuditingHardLinkEventsWithContext(
    _access_granted: u8,
    _security_descriptor: *mut c_void,
    _subject_context: *mut c_void,
) -> u8 {
    0
}
