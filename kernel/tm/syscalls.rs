//! KTM system calls (`Nt*TransactionManager`, `Nt*ResourceManager`,
//! `Nt*Transaction`, `Nt*Enlistment`, `Nt*Complete`, `NtFreeze/ThawTransactions`).
//!
//! Every raw caller pointer is wrapped into a `Caller*` handle at the `svc::nt`
//! boundary thunk (`register_services!`), and all four KTM object bodies are
//! `SafeBody`, so this entire module is enforced 100% safe Rust via
//! `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use super::{
    Enlistment, ResourceManager, Transaction, TransactionManager, create_enlistment_handle,
    create_rm, create_tm, create_tx, enumerate_en_guids, enumerate_rm_guids, enumerate_tm_guids,
    enumerate_tx_guids, find_en_by_guid, find_rm_by_guid, find_tm_by_guid, find_tx_by_guid,
    freeze_transactions, guid_key, new_guid, register_rm, register_tm, register_tx,
    thaw_transactions, tx_err_status, wait_until_thawed,
};
use crate::ke;
use crate::ob::{handle, object};
use crate::svc::capture::{self, CallerIn, CallerInBuf, CallerOut, CallerOutBuf};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use nk_ntabi::etw::GUID;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

const TRANSACTION_MANAGER_VOLATILE: u32 = 0x0000_0001;

// Windows KTM access right masks (`wdm.h` / `ktmtypes.h`).
const TRANSACTIONMANAGER_QUERY_INFORMATION: u32 = 0x0001;
const TRANSACTIONMANAGER_SET_INFORMATION: u32 = 0x0002;
const TRANSACTIONMANAGER_RECOVER: u32 = 0x0004;
const TRANSACTIONMANAGER_CREATE_RM: u32 = 0x0010;
const TRANSACTIONMANAGER_BIND_TRANSACTION: u32 = 0x0020;

const RESOURCEMANAGER_QUERY_INFORMATION: u32 = 0x0001;
const RESOURCEMANAGER_SET_INFORMATION: u32 = 0x0002;
const RESOURCEMANAGER_RECOVER: u32 = 0x0004;
const RESOURCEMANAGER_ENLIST: u32 = 0x0008;
const RESOURCEMANAGER_GET_NOTIFICATION: u32 = 0x0010;

const TRANSACTION_QUERY_INFORMATION: u32 = 0x0001;
const TRANSACTION_SET_INFORMATION: u32 = 0x0002;
const TRANSACTION_ENLIST: u32 = 0x0004;
const TRANSACTION_COMMIT: u32 = 0x0008;
const TRANSACTION_ROLLBACK: u32 = 0x0010;

const ENLISTMENT_QUERY_INFORMATION: u32 = 0x0001;
const ENLISTMENT_SET_INFORMATION: u32 = 0x0002;
const ENLISTMENT_RECOVER: u32 = 0x0004;
const ENLISTMENT_SUBORDINATE_RIGHTS: u32 = 0x0008;
const ENLISTMENT_SUPERIOR_RIGHTS: u32 = 0x0010;

/// Attach the explicit or creator-default security descriptor to a newly created
/// KTM object `ob`, open its creation handle, and write the handle to
/// `out_handle` (closing in the caller's handle table on copy fault) (`SEC-5`).
#[allow(clippy::too_many_arguments)]
fn finish_ktm_create<T: object::TypedBody>(
    ob: object::ObRef<T>,
    desired_access: u32,
    oa_attrs: u32,
    explicit_sd: CallerInBuf,
    out_handle: CallerOut<Handle>,
    publish: impl FnOnce(&object::ObRef<T>),
) -> NTSTATUS {
    let mode = out_handle.mode();
    match crate::se::assign_created_sd_from_caller(
        explicit_sd,
        false,
        T::TYPE.generic_mapping_ref(),
    ) {
        Ok(Some(sd_bytes)) => {
            if !crate::ob::security::set_typed(&ob, &sd_bytes) {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
        }
        Ok(None) => {}
        Err(st) => return st,
    }
    // Publish into `TM_REGISTRY` only AFTER `ob::security::set_typed` succeeds (`TM-3`).
    publish(&ob);
    let h = match open_ktm_handle(&ob, desired_access, oa_attrs, mode) {
        Ok(h) => h,
        Err(st) => return st,
    };
    drop(ob);
    if let Err(st) = out_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// Enforce `ob::check_access_typed` on an existing KTM object `ob`, open a
/// handle with the granted access mask, and write it to `out_handle` (`SEC-5`).
fn finish_ktm_open<T: object::TypedBody>(
    ob: object::ObRef<T>,
    desired_access: u32,
    oa_attrs: u32,
    out_handle: CallerOut<Handle>,
) -> NTSTATUS {
    let mode = out_handle.mode();
    let force_check = (oa_attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0;
    let granted = match crate::ob::check_access_typed(&ob, desired_access, mode, force_check) {
        Ok(g) => g,
        Err(st) => return st,
    };
    let h = match open_ktm_handle(&ob, granted, oa_attrs, mode) {
        Ok(h) => h,
        Err(st) => return st,
    };
    drop(ob);
    if let Err(st) = out_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// Open a handle for `ob` respecting `mode` and `OBJECT_ATTRIBUTES.Attributes`.
fn open_ktm_handle<T: object::TypedBody>(
    ob: &object::ObRef<T>,
    desired_access: u32,
    oa_attrs: u32,
    mode: i8,
) -> Result<Handle, NTSTATUS> {
    let kernel_handle = handle::is_kernel_handle_open(mode, oa_attrs);
    let h_attrs = nk_ob::handles::Attributes {
        inherit: (oa_attrs & nk_ntabi::ob::OBJ_INHERIT) != 0,
        protect_from_close: false,
    };
    let access = T::TYPE.resolve_access(desired_access);
    handle::open_typed(ob, access, h_attrs, kernel_handle)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
}

/// Reference a KTM object from a handle, verifying its expected `ObjectType`
/// and operation-specific `desired_access` mask.
fn ref_handle<T: object::TypedBody>(
    h: Handle,
    desired_access: u32,
    mode: i8,
) -> Result<object::ObRef<T>, NTSTATUS> {
    handle::reference_typed::<T>(h, desired_access, capture::handle_mode(mode)).map(|(r, _)| r)
}

/// Write a query-information payload back to the caller, updating `return_len`.
fn write_query_payload(
    payload: &[u8],
    info_buf: CallerOutBuf,
    info_len: u32,
    return_len: CallerOut<u32>,
) -> NTSTATUS {
    if let Err(s) = return_len.write_opt(payload.len() as u32) {
        return s;
    }
    if (info_len as usize) < payload.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if let Err(s) = info_buf.copy_from_slice(payload) {
        return s;
    }
    STATUS_SUCCESS
}

// ---- Transaction Manager syscalls ---------------------------------------

/// `NtCreateTransactionManager` (slot 199).
pub fn create_transaction_manager(
    tm_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    log_file_name: CallerIn<UNICODE_STRING>,
    create_options: u32,
    _commit_strength: u32,
) -> NTSTATUS {
    let mode = tm_handle.mode();
    let (oa_attrs, explicit_sd) = match object_attributes.capture_oa() {
        Ok(Some(oa)) => (oa.attributes, oa.security_descriptor_buf(mode)),
        Ok(None) => (0, CallerInBuf::null(mode)),
        Err(st) => return st,
    };
    let log_name = match log_file_name.capture_unicode_string() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let guid = new_guid();
    let volatile = (create_options & TRANSACTION_MANAGER_VOLATILE) != 0 || log_name.is_empty();
    let Some(tm) = create_tm(guid, log_name, volatile) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    finish_ktm_create(
        tm,
        desired_access,
        oa_attrs,
        explicit_sd,
        tm_handle,
        register_tm,
    )
}

/// `NtOpenTransactionManager` (slot 305).
pub fn open_transaction_manager(
    tm_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    _log_file_name: CallerIn<UNICODE_STRING>,
    tm_identity: CallerIn<GUID>,
    _open_options: u32,
) -> NTSTATUS {
    let guid = match tm_identity.read_opt() {
        Ok(Some(g)) => g,
        Ok(None) => return STATUS_OBJECT_NAME_NOT_FOUND,
        Err(st) => return st,
    };
    let oa_attrs = match object_attributes.capture_oa() {
        Ok(Some(oa)) => oa.attributes,
        Ok(None) => 0,
        Err(st) => return st,
    };
    let Some(body) = find_tm_by_guid(&guid) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    finish_ktm_open(body, desired_access, oa_attrs, tm_handle)
}

/// `NtQueryInformationTransactionManager` (slot 334).
pub fn query_information_transaction_manager(
    tm_handle: Handle,
    info_class: u32,
    info_buf: CallerOutBuf,
    info_len: u32,
    return_len: CallerOut<u32>,
) -> NTSTATUS {
    const TM_BASIC_INFO: u32 = 0;
    const TM_LOG_INFO: u32 = 1;
    const TM_LOGPATH_INFO: u32 = 2;
    const TM_RECOVERY_INFO: u32 = 4;
    let mode = return_len.mode();
    let tm = match ref_handle::<TransactionManager>(
        tm_handle,
        TRANSACTIONMANAGER_QUERY_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let mut payload = Vec::new();
    let st = match info_class {
        TM_BASIC_INFO => {
            // `TRANSACTIONMANAGER_BASIC_INFORMATION`: GUID(16) + VirtualClock(8) = 24 bytes.
            payload.extend_from_slice(&guid_key(&tm.guid));
            payload.extend_from_slice(&tm.virtual_clock.load(Ordering::Acquire).to_le_bytes());
            STATUS_SUCCESS
        }
        TM_LOG_INFO => {
            // `TRANSACTIONMANAGER_LOG_INFORMATION`: LogIdentity GUID(16).
            payload.extend_from_slice(&guid_key(&tm.guid));
            STATUS_SUCCESS
        }
        TM_LOGPATH_INFO => {
            // `TRANSACTIONMANAGER_LOGPATH_INFORMATION`: LogPathLength(4) + UTF-16 chars.
            let byte_len = (tm.log_file_name.len() * 2) as u32;
            payload.extend_from_slice(&byte_len.to_le_bytes());
            for &ch in &tm.log_file_name {
                payload.extend_from_slice(&ch.to_le_bytes());
            }
            STATUS_SUCCESS
        }
        TM_RECOVERY_INFO => {
            // `TRANSACTIONMANAGER_RECOVERY_INFORMATION`: LastRecoveredLsn(8).
            let lsn = tm.log_offset.load(Ordering::Acquire);
            payload.extend_from_slice(&lsn.to_le_bytes());
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    };
    drop(tm);
    if !nt_success(st) {
        return st;
    }
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationTransactionManager` (slot 413).
pub fn set_information_transaction_manager(
    tm_handle: Handle,
    info_class: u32,
    info_buf: CallerInBuf,
    _info_len: u32,
) -> NTSTATUS {
    let _body = match ref_handle::<TransactionManager>(
        tm_handle,
        TRANSACTIONMANAGER_SET_INFORMATION,
        info_buf.mode(),
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    match info_class {
        0..=4 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtRecoverTransactionManager` (slot 363).
///
/// Volatile transaction managers succeed immediately; persistent disk-backed
/// transaction managers replay their WAL log file via [`TransactionManager::recover_log`],
/// restoring `log_offset`, `virtual_clock`, and pending unforgotten enlistments.
pub extern "C" fn NtRecoverTransactionManager(tm_handle: Handle) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle::<TransactionManager>(tm_handle, TRANSACTIONMANAGER_RECOVER, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    body.recover_log()
}

/// `NtRollforwardTransactionManager` (slot 385).
pub fn rollforward_transaction_manager(
    tm_handle: Handle,
    tm_virtual_clock: CallerIn<i64>,
) -> NTSTATUS {
    let body = match ref_handle::<TransactionManager>(
        tm_handle,
        TRANSACTIONMANAGER_RECOVER,
        tm_virtual_clock.mode(),
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let st = body.recover_log();
    if !nt_success(st) {
        return st;
    }
    match tm_virtual_clock.read_opt() {
        Ok(Some(clk)) => {
            let _ = body.virtual_clock.fetch_max(clk, Ordering::AcqRel);
        }
        Ok(None) => {}
        Err(st) => return st,
    }
    STATUS_SUCCESS
}

/// `NtRenameTransactionManager` (slot 371): log-file rename requires persistent
/// CLFS log storage.
pub fn rename_transaction_manager(
    _log_file_name: CallerIn<UNICODE_STRING>,
    _existing_tm_guid: CallerIn<GUID>,
) -> NTSTATUS {
    STATUS_NOT_IMPLEMENTED
}

// ---- Resource Manager syscalls ------------------------------------------

/// `NtCreateResourceManager` (slot 189).
#[allow(clippy::too_many_arguments)]
pub fn create_resource_manager(
    rm_handle: CallerOut<Handle>,
    desired_access: u32,
    tm_handle: Handle,
    rm_guid: CallerIn<GUID>,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    create_options: u32,
    description: CallerIn<UNICODE_STRING>,
) -> NTSTATUS {
    let mode = rm_handle.mode();
    let tm_body =
        match ref_handle::<TransactionManager>(tm_handle, TRANSACTIONMANAGER_CREATE_RM, mode) {
            Ok(b) => b,
            Err(st) => return st,
        };
    let guid = match rm_guid.read_opt() {
        Ok(Some(g)) => g,
        Ok(None) => new_guid(),
        Err(st) => return st,
    };
    let (oa_attrs, explicit_sd) = match object_attributes.capture_oa() {
        Ok(Some(oa)) => (oa.attributes, oa.security_descriptor_buf(mode)),
        Ok(None) => (0, CallerInBuf::null(mode)),
        Err(st) => return st,
    };
    let desc = match description.capture_unicode_string() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let Some(rm) = create_rm(guid, tm_body, create_options, desc) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    finish_ktm_create(
        rm,
        desired_access,
        oa_attrs,
        explicit_sd,
        rm_handle,
        register_rm,
    )
}

/// `NtOpenResourceManager` (slot 298).
pub fn open_resource_manager(
    rm_handle: CallerOut<Handle>,
    desired_access: u32,
    tm_handle: Handle,
    rm_guid: CallerIn<GUID>,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
) -> NTSTATUS {
    let mode = rm_handle.mode();
    let tm_body = match ref_handle::<TransactionManager>(tm_handle, 0, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let guid = match rm_guid.read_opt() {
        Ok(Some(g)) => g,
        Ok(None) => return STATUS_OBJECT_NAME_NOT_FOUND,
        Err(st) => return st,
    };
    let oa_attrs = match object_attributes.capture_oa() {
        Ok(Some(oa)) => oa.attributes,
        Ok(None) => 0,
        Err(st) => return st,
    };
    let found = find_rm_by_guid(&guid, &tm_body);
    drop(tm_body);
    let Some(body) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    finish_ktm_open(body, desired_access, oa_attrs, rm_handle)
}

/// `NtQueryInformationResourceManager` (slot 332).
pub fn query_information_resource_manager(
    rm_handle: Handle,
    info_class: u32,
    info_buf: CallerOutBuf,
    info_len: u32,
    return_len: CallerOut<u32>,
) -> NTSTATUS {
    const RM_BASIC_INFO: u32 = 0;
    const RM_COMPLETION_INFO: u32 = 1;
    let mode = return_len.mode();
    let rm = match ref_handle::<ResourceManager>(rm_handle, RESOURCEMANAGER_QUERY_INFORMATION, mode)
    {
        Ok(b) => b,
        Err(st) => return st,
    };
    let mut payload = Vec::new();
    let st = match info_class {
        RM_BASIC_INFO => {
            // `RESOURCEMANAGER_BASIC_INFORMATION`: GUID(16) + DescLen(4) + Desc UTF-16.
            payload.extend_from_slice(&guid_key(&rm.guid));
            let blen = (rm.description.len() * 2) as u32;
            payload.extend_from_slice(&blen.to_le_bytes());
            for &ch in &rm.description {
                payload.extend_from_slice(&ch.to_le_bytes());
            }
            STATUS_SUCCESS
        }
        RM_COMPLETION_INFO => {
            payload.resize(16, 0);
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    };
    drop(rm);
    if !nt_success(st) {
        return st;
    }
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationResourceManager` (slot 409).
pub fn set_information_resource_manager(
    rm_handle: Handle,
    info_class: u32,
    info_buf: CallerInBuf,
    _info_len: u32,
) -> NTSTATUS {
    let _body = match ref_handle::<ResourceManager>(
        rm_handle,
        RESOURCEMANAGER_SET_INFORMATION,
        info_buf.mode(),
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    match info_class {
        0 | 1 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtRecoverResourceManager` (slot 362).
pub extern "C" fn NtRecoverResourceManager(rm_handle: Handle) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle::<ResourceManager>(rm_handle, RESOURCEMANAGER_RECOVER, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    body.recover()
}

/// `NtGetNotificationResourceManager` (slot 250).
#[allow(clippy::too_many_arguments)]
pub fn get_notification_resource_manager(
    rm_handle: Handle,
    transaction_notification: CallerOutBuf,
    notification_length: u32,
    timeout: CallerIn<i64>,
    return_length: CallerOut<u32>,
    _async_flag: u32,
    _async_context: usize,
) -> NTSTATUS {
    // `TRANSACTION_NOTIFICATION` header is 32 bytes:
    // +0: TransactionKey (PVOID, 8)
    // +8: TransactionNotification (u32, 4)
    // +12: pad (4)
    // +16: TmVirtualClock (i64, 8)
    // +24: ArgumentLength (u32, 4)
    // +28: pad (4)
    const HDR_SIZE: usize = 32;
    let mode = timeout.mode();
    let to = match timeout.read_opt() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let rm = match ref_handle::<ResourceManager>(rm_handle, RESOURCEMANAGER_GET_NOTIFICATION, mode)
    {
        Ok(b) => b,
        Err(st) => return st,
    };
    let abs_deadline_interrupt: Option<u64> = match to {
        None => None,
        Some(0) => Some(0),
        Some(v) if v < 0 => Some(ke::time::interrupt_time().saturating_add(v.unsigned_abs())),
        Some(_) => None,
    };
    let item = loop {
        if let Some(n) = rm.state.lock().notifications.pop_front() {
            break Ok(n);
        }
        rm.reset_notify();
        // Re-check after reset to avoid lost wakeup. If more notifications
        // remain queued after popping one, re-signal `notify_event` so
        // concurrent multi-waiters on the same RM are not stranded asleep.
        let (recheck, more) = {
            let mut st = rm.state.lock();
            let popped = st.notifications.pop_front();
            let more = !st.notifications.is_empty();
            (popped, more)
        };
        if let Some(n) = recheck {
            if more {
                rm.signal_notify();
            }
            break Ok(n);
        }
        let step_to = match (to, abs_deadline_interrupt) {
            (None, _) => None,
            (Some(0), _) => break Err(STATUS_TIMEOUT),
            (Some(v), None) => Some(v),
            (Some(_), Some(due)) => {
                let now = ke::time::interrupt_time();
                if now >= due {
                    break Err(STATUS_TIMEOUT);
                }
                Some(-((due - now) as i64))
            }
        };
        let wst = rm.wait_notify(step_to, mode);
        if wst == ke::wait::STATUS_TIMEOUT {
            break Err(STATUS_TIMEOUT);
        }
        if wst != 0 {
            break Err(wst as NTSTATUS);
        }
    };
    let n = match item {
        Ok(n) => n,
        Err(st) => return st,
    };
    let requeue = |n| {
        rm.state.lock().notifications.push_front(n);
        rm.signal_notify();
    };
    let total = HDR_SIZE + n.argument.len();
    if let Err(st) = return_length.write_opt(total as u32) {
        requeue(n);
        return st;
    }
    if (notification_length as usize) < total {
        // Re-queue at head so the caller can retry with a larger buffer.
        requeue(n);
        return STATUS_BUFFER_TOO_SMALL;
    }
    // Keep `rm` alive across serialization and copy-out so an OOM or user
    // copy fault re-queues `n` at the front instead of silently dropping it (TM-1).
    let Ok(mut out) = crate::rt::try_vec_with_capacity::<u8>(total) else {
        requeue(n);
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    out.extend_from_slice(&(n.transaction_key as u64).to_le_bytes());
    out.extend_from_slice(&n.notification.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&n.virtual_clock.to_le_bytes());
    out.extend_from_slice(&(n.argument.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&n.argument);
    if let Err(st) = transaction_notification.copy_from_slice(&out) {
        requeue(n);
        return st;
    }
    drop(rm);
    STATUS_SUCCESS
}

// ---- Transaction syscalls -----------------------------------------------

/// `NtCreateTransaction` (slot 198).
#[allow(clippy::too_many_arguments)]
pub fn create_transaction(
    tx_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    uow: CallerIn<GUID>,
    tm_handle: Handle,
    _create_options: u32,
    isolation_level: u32,
    isolation_flags: u32,
    timeout: CallerIn<i64>,
    description: CallerIn<UNICODE_STRING>,
) -> NTSTATUS {
    let mode = tx_handle.mode();
    let tm_body = if tm_handle.is_null() {
        None
    } else {
        match ref_handle::<TransactionManager>(tm_handle, TRANSACTIONMANAGER_BIND_TRANSACTION, mode)
        {
            Ok(b) => {
                // Reject new transactions on a persistent TM until initial
                // log recovery (`NtRecoverTransactionManager`) brings it online.
                if !b.is_online() {
                    return STATUS_TRANSACTIONMANAGER_NOT_ONLINE;
                }
                Some(b)
            }
            Err(st) => return st,
        }
    };
    let guid = match uow.read_opt() {
        Ok(Some(g)) => g,
        Ok(None) => new_guid(),
        Err(st) => return st,
    };
    let (oa_attrs, explicit_sd) = match object_attributes.capture_oa() {
        Ok(Some(oa)) => (oa.attributes, oa.security_descriptor_buf(mode)),
        Ok(None) => (0, CallerInBuf::null(mode)),
        Err(st) => return st,
    };
    let to_val = match timeout.read_opt() {
        Ok(Some(v)) => v,
        Ok(None) => 0,
        Err(st) => return st,
    };
    let desc = match description.capture_unicode_string() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let Some(tx) = create_tx(
        guid,
        tm_body,
        isolation_level,
        isolation_flags,
        to_val,
        desc,
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    finish_ktm_create(
        tx,
        desired_access,
        oa_attrs,
        explicit_sd,
        tx_handle,
        register_tx,
    )
}

/// `NtOpenTransaction` (slot 304).
pub fn open_transaction(
    tx_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    uow: CallerIn<GUID>,
    _tm_handle: Handle,
) -> NTSTATUS {
    let guid = match uow.read_opt() {
        Ok(Some(g)) => g,
        Ok(None) => return STATUS_OBJECT_NAME_NOT_FOUND,
        Err(st) => return st,
    };
    let oa_attrs = match object_attributes.capture_oa() {
        Ok(Some(oa)) => oa.attributes,
        Ok(None) => 0,
        Err(st) => return st,
    };
    let Some(body) = find_tx_by_guid(&guid) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    finish_ktm_open(body, desired_access, oa_attrs, tx_handle)
}

/// `NtCommitTransaction` (slot 153).
pub extern "C" fn NtCommitTransaction(tx_handle: Handle, wait: u8) -> NTSTATUS {
    let mode = capture::mode();
    let tx = match ref_handle::<Transaction>(tx_handle, TRANSACTION_COMMIT, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let freeze_st = wait_until_thawed(mode);
    if freeze_st != STATUS_SUCCESS {
        return freeze_st;
    }
    let res = tx.state.lock().machine.begin_commit();
    match res {
        Ok(actions) => {
            let dst = tx.dispatch_actions(actions);
            if !nt_success(dst) {
                dst
            } else if wait != 0 {
                let wst = tx.wait_done(mode);
                if wst != 0 {
                    wst as NTSTATUS
                } else {
                    let outcome = tx.state.lock().machine.outcome();
                    if outcome == nk_tm::state::Outcome::Aborted {
                        STATUS_TRANSACTION_ALREADY_ABORTED
                    } else {
                        STATUS_SUCCESS
                    }
                }
            } else {
                STATUS_SUCCESS
            }
        }
        Err(e) => tx_err_status(e),
    }
}

/// `NtRollbackTransaction` (slot 384).
pub extern "C" fn NtRollbackTransaction(tx_handle: Handle, wait: u8) -> NTSTATUS {
    let mode = capture::mode();
    let tx = match ref_handle::<Transaction>(tx_handle, TRANSACTION_ROLLBACK, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let res = tx.state.lock().machine.begin_rollback();
    match res {
        Ok(actions) => {
            let dst = tx.dispatch_actions(actions);
            if !nt_success(dst) {
                dst
            } else if wait != 0 {
                let wst = tx.wait_done(mode);
                if wst != 0 {
                    wst as NTSTATUS
                } else {
                    STATUS_SUCCESS
                }
            } else {
                STATUS_SUCCESS
            }
        }
        Err(e) => tx_err_status(e),
    }
}

/// `NtCreateRegistryTransaction` (slot 188): create a lightweight registry
/// transaction backed by a KTM `Transaction` object (`NetSetupSvc.dll`).
pub fn create_registry_transaction(
    tx_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    create_options: u32,
) -> NTSTATUS {
    let mode = tx_handle.mode();
    let eff_access = if desired_access == 0 {
        TRANSACTION_COMMIT | TRANSACTION_ROLLBACK | TRANSACTION_QUERY_INFORMATION
    } else {
        desired_access
    };
    create_transaction(
        tx_handle,
        eff_access,
        object_attributes,
        CallerIn::null(mode),
        Handle::NULL,
        create_options,
        0,
        0,
        CallerIn::null(mode),
        CallerIn::null(mode),
    )
}

/// `NtOpenRegistryTransaction` (slot 297): open a named lightweight registry
/// transaction.
pub fn open_registry_transaction(
    tx_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
) -> NTSTATUS {
    let mode = tx_handle.mode();
    open_transaction(
        tx_handle,
        desired_access,
        object_attributes,
        CallerIn::null(mode),
        Handle::NULL,
    )
}

/// `NtCommitRegistryTransaction` (slot 152): commit a lightweight registry
/// transaction synchronously.
pub extern "C" fn NtCommitRegistryTransaction(tx_handle: Handle, _flags: u32) -> NTSTATUS {
    NtCommitTransaction(tx_handle, 1)
}

/// `NtRollbackRegistryTransaction` (slot 383): roll back a lightweight
/// registry transaction synchronously.
pub extern "C" fn NtRollbackRegistryTransaction(tx_handle: Handle, _flags: u32) -> NTSTATUS {
    NtRollbackTransaction(tx_handle, 1)
}

/// `NtQueryInformationTransaction` (slot 333).
pub fn query_information_transaction(
    tx_handle: Handle,
    info_class: u32,
    info_buf: CallerOutBuf,
    info_len: u32,
    return_len: CallerOut<u32>,
) -> NTSTATUS {
    const TX_BASIC_INFO: u32 = 0;
    const TX_PROPERTIES_INFO: u32 = 1;
    let mode = return_len.mode();
    let tx = match ref_handle::<Transaction>(tx_handle, TRANSACTION_QUERY_INFORMATION, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let mut payload = Vec::new();
    let st = {
        let s = tx.state.lock();
        let state_val = s.machine.tx_state() as u32;
        let outcome_val = s.machine.outcome() as u32;
        match info_class {
            TX_BASIC_INFO => {
                // `TRANSACTION_BASIC_INFORMATION`: GUID(16) + State(4) + Outcome(4) = 24 bytes.
                payload.extend_from_slice(&guid_key(&tx.guid));
                payload.extend_from_slice(&state_val.to_le_bytes());
                payload.extend_from_slice(&outcome_val.to_le_bytes());
                STATUS_SUCCESS
            }
            TX_PROPERTIES_INFO => {
                // `TRANSACTION_PROPERTIES_INFORMATION`:
                // IsolationLevel(4) + IsolationFlags(4) + Timeout(8) + Outcome(4) + DescLen(4) + Desc.
                payload.extend_from_slice(&tx.isolation_level.to_le_bytes());
                payload.extend_from_slice(&tx.isolation_flags.to_le_bytes());
                payload.extend_from_slice(&s.timeout.to_le_bytes());
                payload.extend_from_slice(&outcome_val.to_le_bytes());
                let dlen = (s.description.len() * 2) as u32;
                payload.extend_from_slice(&dlen.to_le_bytes());
                for &ch in &s.description {
                    payload.extend_from_slice(&ch.to_le_bytes());
                }
                STATUS_SUCCESS
            }
            _ => STATUS_INVALID_INFO_CLASS,
        }
    };
    drop(tx);
    if !nt_success(st) {
        return st;
    }
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationTransaction` (slot 412).
///
/// Implements `TransactionPropertiesInformation` (updating timeout and
/// description); returns `STATUS_INVALID_INFO_CLASS` or `STATUS_NOT_IMPLEMENTED`
/// for unsupported classes.
pub fn set_information_transaction(
    tx_handle: Handle,
    info_class: u32,
    info_buf: CallerInBuf,
    info_len: u32,
) -> NTSTATUS {
    const TX_PROPERTIES_INFO: u32 = 1;
    const TX_PROPS_HEADER: usize = 24;
    let tx =
        match ref_handle::<Transaction>(tx_handle, TRANSACTION_SET_INFORMATION, info_buf.mode()) {
            Ok(b) => b,
            Err(st) => return st,
        };
    match info_class {
        TX_PROPERTIES_INFO => {
            if info_buf.is_null() || (info_len as usize) < TX_PROPS_HEADER || info_len > 64 * 1024 {
                STATUS_INVALID_PARAMETER
            } else {
                match info_buf.capture_bytes(info_len as usize) {
                    Ok(bytes) => {
                        let new_timeout =
                            i64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
                        let desc_len =
                            u32::from_le_bytes(bytes[20..24].try_into().unwrap_or([0; 4])) as usize;
                        if (desc_len & 1) != 0 || TX_PROPS_HEADER + desc_len > bytes.len() {
                            STATUS_INVALID_PARAMETER
                        } else {
                            let new_desc: Vec<u16> = bytes
                                [TX_PROPS_HEADER..TX_PROPS_HEADER + desc_len]
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|&b| u16::from_le_bytes(b))
                                .collect();
                            let mut s = tx.state.lock();
                            s.timeout = new_timeout;
                            s.description = new_desc;
                            STATUS_SUCCESS
                        }
                    }
                    Err(s) => s,
                }
            }
        }
        0 | 2..=4 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtEnumerateTransactionObject` (slot 225).
pub fn enumerate_transaction_object(
    root_object_handle: Handle,
    query_type: u32,
    object_cursor: CallerOutBuf,
    cursor_length: u32,
    return_length: CallerOut<u32>,
) -> NTSTATUS {
    // `KTMOBJECT_CURSOR`: LastQuery GUID(16) + ObjectIdCount(4) + ObjectIds[N].
    const SE_BACKUP_PRIVILEGE: nk_ntabi::se::LUID = nk_ntabi::se::LUID {
        LowPart: 17,
        HighPart: 0,
    };
    let mode = return_length.mode();
    let guids: Vec<[u8; 16]> = match query_type {
        0 => {
            // Enumerate transactions (optionally scoped to a TM handle).
            let tm_filter = if !root_object_handle.is_null() {
                match ref_handle::<TransactionManager>(
                    root_object_handle,
                    TRANSACTIONMANAGER_QUERY_INFORMATION,
                    mode,
                ) {
                    Ok(b) => Some(b),
                    Err(st) => return st,
                }
            } else {
                if mode != nk_ntabi::io::KERNEL_MODE
                    && crate::se::access::SeSinglePrivilegeCheck(SE_BACKUP_PRIVILEGE, mode) == 0
                {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
                None
            };
            enumerate_tx_guids(tm_filter.as_ref())
        }
        1 => {
            // Enumerate transaction managers (global; requires null root handle
            // and SeBackupPrivilege for UserMode callers).
            if !root_object_handle.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            if mode != nk_ntabi::io::KERNEL_MODE
                && crate::se::access::SeSinglePrivilegeCheck(SE_BACKUP_PRIVILEGE, mode) == 0
            {
                return STATUS_PRIVILEGE_NOT_HELD;
            }
            enumerate_tm_guids()
        }
        2 => {
            // Enumerate resource managers scoped to a TM handle.
            let tm_body = match ref_handle::<TransactionManager>(
                root_object_handle,
                TRANSACTIONMANAGER_QUERY_INFORMATION,
                mode,
            ) {
                Ok(b) => b,
                Err(st) => return st,
            };
            enumerate_rm_guids(&tm_body)
        }
        3 => {
            // Enumerate enlistments scoped to an RM handle.
            let rm_body = match ref_handle::<ResourceManager>(
                root_object_handle,
                RESOURCEMANAGER_QUERY_INFORMATION,
                mode,
            ) {
                Ok(b) => b,
                Err(st) => return st,
            };
            enumerate_en_guids(&rm_body)
        }
        _ => return STATUS_INVALID_PARAMETER,
    };
    let needed = 20 + guids.len() * 16;
    if let Err(st) = return_length.write_opt(needed as u32) {
        return st;
    }
    if (cursor_length as usize) < 20 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let max_fit = ((cursor_length as usize) - 20) / 16;
    let emit = guids.len().min(max_fit);
    let Ok(mut out) = crate::rt::try_vec_with_capacity::<u8>(20 + emit * 16) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&(emit as u32).to_le_bytes());
    for g in guids.iter().take(emit) {
        out.extend_from_slice(g);
    }
    if let Err(st) = object_cursor.copy_from_slice(&out) {
        return st;
    }
    if emit == 0 {
        STATUS_NO_MORE_ENTRIES
    } else {
        STATUS_SUCCESS
    }
}

/// `NtFreezeTransactions` (slot 239).
pub fn freeze_transactions_svc(
    _freeze_timeout: CallerIn<i64>,
    thaw_timeout: CallerIn<i64>,
) -> NTSTATUS {
    const SE_BACKUP_PRIVILEGE: nk_ntabi::se::LUID = nk_ntabi::se::LUID {
        LowPart: 17,
        HighPart: 0,
    };
    let mode = thaw_timeout.mode();
    if mode != nk_ntabi::io::KERNEL_MODE
        && crate::se::access::SeSinglePrivilegeCheck(SE_BACKUP_PRIVILEGE, mode) == 0
    {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    let thaw_opt = match thaw_timeout.read_opt() {
        Ok(v) => v,
        Err(st) => return st,
    };
    freeze_transactions(thaw_opt, capture::is_user(mode));
    STATUS_SUCCESS
}

/// `NtThawTransactions` (slot 450).
pub extern "C" fn NtThawTransactions() -> NTSTATUS {
    const SE_BACKUP_PRIVILEGE: nk_ntabi::se::LUID = nk_ntabi::se::LUID {
        LowPart: 17,
        HighPart: 0,
    };
    let mode = capture::mode();
    if mode != nk_ntabi::io::KERNEL_MODE
        && crate::se::access::SeSinglePrivilegeCheck(SE_BACKUP_PRIVILEGE, mode) == 0
    {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    thaw_transactions()
}

// ---- Enlistment syscalls ------------------------------------------------

/// `NtCreateEnlistment` (slot 169).
#[allow(clippy::too_many_arguments)]
pub fn create_enlistment(
    en_handle: CallerOut<Handle>,
    desired_access: u32,
    rm_handle: Handle,
    tx_handle: Handle,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    create_options: u32,
    notification_mask: u32,
    enlistment_key: CallerInBuf,
) -> NTSTATUS {
    let mode = en_handle.mode();
    let rm_body = match ref_handle::<ResourceManager>(rm_handle, RESOURCEMANAGER_ENLIST, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let tx_body = match ref_handle::<Transaction>(tx_handle, TRANSACTION_ENLIST, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let (oa_attrs, explicit_sd) = match object_attributes.capture_oa() {
        Ok(Some(oa)) => (oa.attributes, oa.security_descriptor_buf(mode)),
        Ok(None) => (0, CallerInBuf::null(mode)),
        Err(st) => return st,
    };
    let h = match create_enlistment_handle(
        &rm_body,
        &tx_body,
        desired_access,
        oa_attrs,
        explicit_sd,
        create_options,
        notification_mask,
        enlistment_key.addr(),
        mode,
    ) {
        Ok(h) => h,
        Err(st) => return st,
    };
    drop(tx_body);
    drop(rm_body);
    if let Err(wst) = en_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), capture::handle_mode(mode));
        return wst;
    }
    STATUS_SUCCESS
}

/// `NtOpenEnlistment` (slot 284).
pub fn open_enlistment(
    en_handle: CallerOut<Handle>,
    desired_access: u32,
    rm_handle: Handle,
    en_guid: CallerIn<GUID>,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
) -> NTSTATUS {
    let mode = en_handle.mode();
    let rm_body = match ref_handle::<ResourceManager>(rm_handle, 0, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let guid = match en_guid.read_opt() {
        Ok(Some(g)) => g,
        Ok(None) => return STATUS_OBJECT_NAME_NOT_FOUND,
        Err(st) => return st,
    };
    let oa_attrs = match object_attributes.capture_oa() {
        Ok(Some(oa)) => oa.attributes,
        Ok(None) => 0,
        Err(st) => return st,
    };
    let found = find_en_by_guid(&guid, &rm_body);
    drop(rm_body);
    let Some(body) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    finish_ktm_open(body, desired_access, oa_attrs, en_handle)
}

/// `NtQueryInformationEnlistment` (slot 329).
pub fn query_information_enlistment(
    en_handle: Handle,
    info_class: u32,
    info_buf: CallerOutBuf,
    info_len: u32,
    return_len: CallerOut<u32>,
) -> NTSTATUS {
    const EN_BASIC_INFO: u32 = 0;
    const EN_RECOVERY_INFO: u32 = 1;
    let mode = return_len.mode();
    let en = match ref_handle::<Enlistment>(en_handle, ENLISTMENT_QUERY_INFORMATION, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let mut payload = Vec::new();
    let st = match info_class {
        EN_BASIC_INFO => {
            // `ENLISTMENT_BASIC_INFORMATION`: EnlistmentId(16) + TransactionId(16) + RmId(16) = 48B.
            payload.extend_from_slice(&guid_key(&en.guid));
            payload.extend_from_slice(&guid_key(&en.tx_guid));
            payload.extend_from_slice(&guid_key(&en.rm_guid()));
            STATUS_SUCCESS
        }
        EN_RECOVERY_INFO => {
            let rec = en.recovery_info.lock();
            payload.extend_from_slice(&rec);
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    };
    drop(en);
    if !nt_success(st) {
        return st;
    }
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationEnlistment` (slot 406).
pub fn set_information_enlistment(
    en_handle: Handle,
    info_class: u32,
    info_buf: CallerInBuf,
    info_len: u32,
) -> NTSTATUS {
    const EN_RECOVERY_INFO: u32 = 1;
    let body =
        match ref_handle::<Enlistment>(en_handle, ENLISTMENT_SET_INFORMATION, info_buf.mode()) {
            Ok(b) => b,
            Err(st) => return st,
        };
    match info_class {
        EN_RECOVERY_INFO => {
            if info_buf.is_null() || info_len > 64 * 1024 {
                STATUS_INVALID_PARAMETER
            } else {
                match info_buf.capture_bytes(info_len as usize) {
                    Ok(bytes) => body.set_recovery_info(bytes),
                    Err(s) => s,
                }
            }
        }
        0 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// Shared helper for `Nt{PrePrepare,Prepare,Commit,Rollback}Complete`,
/// `NtRollbackEnlistment`, and `NtReadOnlyEnlistment`.
fn enlistment_handle_op(
    en_handle: Handle,
    tm_virtual_clock: CallerIn<i64>,
    desired_access: u32,
    op: unsafe extern "C" fn(*mut Enlistment, *const i64) -> NTSTATUS,
) -> NTSTATUS {
    let clk_opt = match tm_virtual_clock.read_opt() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let body = match ref_handle::<Enlistment>(en_handle, desired_access, tm_virtual_clock.mode()) {
        Ok(b) => b,
        Err(st) => return st,
    };
    body.complete_op(clk_opt, op)
}

/// `NtPrePrepareComplete` (slot 307).
pub fn pre_prepare_complete(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    enlistment_handle_op(
        en_handle,
        tm_virtual_clock,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        super::TmPrePrepareComplete,
    )
}

/// `NtPrepareComplete` (slot 309).
pub fn prepare_complete(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    enlistment_handle_op(
        en_handle,
        tm_virtual_clock,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        super::TmPrepareComplete,
    )
}

/// `NtCommitComplete` (slot 150).
pub fn commit_complete(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    enlistment_handle_op(
        en_handle,
        tm_virtual_clock,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        super::TmCommitComplete,
    )
}

/// `NtRollbackComplete` (slot 381).
pub fn rollback_complete(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    enlistment_handle_op(
        en_handle,
        tm_virtual_clock,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        super::TmRollbackComplete,
    )
}

/// `NtRollbackEnlistment` (slot 382).
pub fn rollback_enlistment(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    enlistment_handle_op(
        en_handle,
        tm_virtual_clock,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        super::TmRollbackEnlistment,
    )
}

/// `NtReadOnlyEnlistment` (slot 360).
pub fn read_only_enlistment(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    enlistment_handle_op(
        en_handle,
        tm_virtual_clock,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        super::TmReadOnlyEnlistment,
    )
}

/// `NtSinglePhaseReject` (slot 439): single-phase commit optimization is not
/// implemented; validate handle and rights and report `STATUS_NOT_IMPLEMENTED`.
pub fn single_phase_reject(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    let _body = match ref_handle::<Enlistment>(
        en_handle,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        tm_virtual_clock.mode(),
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    STATUS_NOT_IMPLEMENTED
}

/// `NtRecoverEnlistment` (slot 361).
pub fn recover_enlistment(en_handle: Handle, enlistment_key: CallerInBuf) -> NTSTATUS {
    let body = match ref_handle::<Enlistment>(en_handle, ENLISTMENT_RECOVER, enlistment_key.mode())
    {
        Ok(b) => b,
        Err(st) => return st,
    };
    body.request_outcome()
}

/// `NtPrePrepareEnlistment` (slot 308): superior-TM pre-prepare initiation is
/// not implemented; validate handle and superior rights honestly.
pub fn pre_prepare_enlistment(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    let _body = match ref_handle::<Enlistment>(
        en_handle,
        ENLISTMENT_SUPERIOR_RIGHTS,
        tm_virtual_clock.mode(),
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    STATUS_NOT_IMPLEMENTED
}

/// `NtPrepareEnlistment` (slot 310): superior-TM prepare initiation is not
/// implemented; validate handle and superior rights honestly.
pub fn prepare_enlistment(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    let _body = match ref_handle::<Enlistment>(
        en_handle,
        ENLISTMENT_SUPERIOR_RIGHTS,
        tm_virtual_clock.mode(),
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    STATUS_NOT_IMPLEMENTED
}

/// `NtCommitEnlistment` (slot 151): superior-TM commit initiation is not
/// implemented; validate handle and superior rights honestly.
pub fn commit_enlistment(en_handle: Handle, tm_virtual_clock: CallerIn<i64>) -> NTSTATUS {
    let _body = match ref_handle::<Enlistment>(
        en_handle,
        ENLISTMENT_SUPERIOR_RIGHTS,
        tm_virtual_clock.mode(),
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    STATUS_NOT_IMPLEMENTED
}

#[allow(unused_imports)]
pub use crate::svc::nt::{
    NtCommitComplete, NtCommitEnlistment, NtCreateEnlistment, NtCreateRegistryTransaction,
    NtCreateResourceManager, NtCreateTransaction, NtCreateTransactionManager,
    NtEnumerateTransactionObject, NtFreezeTransactions, NtGetNotificationResourceManager,
    NtOpenEnlistment, NtOpenRegistryTransaction, NtOpenResourceManager, NtOpenTransaction,
    NtOpenTransactionManager, NtPrePrepareComplete, NtPrePrepareEnlistment, NtPrepareComplete,
    NtPrepareEnlistment, NtQueryInformationEnlistment, NtQueryInformationResourceManager,
    NtQueryInformationTransaction, NtQueryInformationTransactionManager, NtReadOnlyEnlistment,
    NtRecoverEnlistment, NtRenameTransactionManager, NtRollbackComplete, NtRollbackEnlistment,
    NtRollforwardTransactionManager, NtSetInformationEnlistment, NtSetInformationResourceManager,
    NtSetInformationTransaction, NtSetInformationTransactionManager, NtSinglePhaseReject,
};
