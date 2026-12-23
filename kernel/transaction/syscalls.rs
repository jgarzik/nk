//! KTM system calls (`Nt*TransactionManager`, `Nt*ResourceManager`,
//! `Nt*Transaction`, `Nt*Enlistment`, `Nt*Complete`, `NtFreeze/ThawTransactions`).
//!
//! Every raw caller pointer is wrapped into a scoped, non-`Copy` `User*<'_>`
//! handle at the `svc::nt` boundary thunk (`register_services!`), and all four
//! KTM object bodies are `SafeBody`, so this entire module is enforced 100%
//! safe Rust via `#![deny(unsafe_code)]` and totality lints.

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{
    EnQueryInfo, EnRecover, EnSetInfo, EnSubordinateRights, EnSuperiorRights, Enlistment,
    EnlistmentOp, ResourceManager, RmEnlist, RmGetNotification, RmQueryInfo, RmRecover, RmSetInfo,
    TmBindTransaction, TmCreateRm, TmQueryInfo, TmRecover, TmSetInfo, Transaction,
    TransactionManager, TxCommit, TxEnlist, TxQueryInfo, TxRollback, TxSetInfo,
    create_enlistment_handle, create_rm, create_tm, create_tx, enumerate_en_guids,
    enumerate_rm_guids, enumerate_tm_guids, enumerate_tx_guids, find_en_by_guid, find_rm_by_guid,
    find_tm_by_guid, find_tx_by_guid, freeze_transactions, guid_key, new_guid, register_rm,
    register_tm, register_tx, tx_err_status, wait_until_thawed,
};
use crate::kcore;
use crate::object::{handle, object};
use crate::syscall::capture::{
    CapturedObjectAttributes, Requestor, UserIn, UserInBuf, UserOut, UserOutBuf, UserVa,
};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use nk_ntabi::etw::GUID;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

const TRANSACTION_MANAGER_VOLATILE: u32 = 0x0000_0001;

/// Attach the explicit or creator-default security descriptor to a newly created
/// KTM object `ob`, open its creation handle, and write the handle to
/// `out_handle` (closing in the caller's handle table on copy fault).
#[allow(clippy::too_many_arguments)]
fn finish_ktm_create<T: object::TypedBody>(
    rq: &Requestor<'_>,
    ob: object::ObRef<T>,
    desired_access: u32,
    oa: Option<&CapturedObjectAttributes>,
    out_handle: UserOut<'_, Handle>,
    publish: impl FnOnce(&object::ObRef<T>) -> Result<(), NtError>,
) -> NtResult {
    if let Some(a) = oa {
        a.validate_for(T::TYPE)?;
    }
    rq.check_desired_access(desired_access)?;
    let oa_attrs = oa.map_or(0, |a| a.attributes());
    if let Some(sd_bytes) =
        crate::security::assign_created_sd_from_oa(oa, false, &T::TYPE.generic_mapping_copy(), rq)?
        && !crate::object::security::set_typed(&ob, &sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    // Publish into `TM_REGISTRY` only AFTER `ob::security::set_typed` succeeds.
    publish(&ob)?;
    let pending = reserve_ktm_handle(rq, &ob, desired_access, oa_attrs)?;
    drop(ob);
    pending.publish_to(out_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// Enforce `ob::check_access_typed` on an existing KTM object `ob`, reserve a
/// handle with the granted access mask, and publish it after copy-out.
fn finish_ktm_open<T: object::TypedBody>(
    rq: &Requestor<'_>,
    ob: object::ObRef<T>,
    desired_access: u32,
    oa_attrs: u32,
    out_handle: UserOut<'_, Handle>,
) -> NtResult {
    let granted = crate::object::check_access_typed(&ob, desired_access, oa_attrs, rq)?;
    let pending = reserve_ktm_handle(rq, &ob, granted, oa_attrs)?;
    drop(ob);
    pending.publish_to(out_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// Reserve a handle for `ob` respecting `rq` and `OBJECT_ATTRIBUTES.Attributes`.
fn reserve_ktm_handle<T: object::TypedBody>(
    rq: &Requestor<'_>,
    ob: &object::ObRef<T>,
    desired_access: u32,
    oa_attrs: u32,
) -> Result<handle::PendingHandle, NtError> {
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let h_attrs = nk_object::handles::Attributes {
        inherit: (oa_attrs & nk_ntabi::ob::OBJ_INHERIT) != 0,
        protect_from_close: false,
    };
    let access = T::TYPE.resolve_access(desired_access);
    handle::PendingHandle::reserve_typed(ob, access, h_attrs, kernel_handle)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))
}

/// Reference a KTM object from a handle, verifying its expected `ObjectType`
/// and operation-specific capability right `R`.
fn ref_handle<T: object::TypedBody, R: handle::Right<T>>(
    rq: &Requestor<'_>,
    h: Handle,
) -> Result<object::ObRef<T>, NtError> {
    handle::lookup::<T, R>(h, rq).map(handle::Granted::into_inner)
}

/// Write a query-information payload back to the caller, updating `return_len`.
fn write_query_payload(
    payload: &[u8],
    mut info_buf: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
    return_len.write_opt(payload_len)?;
    if (info_len as usize) < payload.len() {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    info_buf.copy_from_slice(payload)?;
    Ok(NtSuccess::SUCCESS)
}

// ---- Transaction Manager syscalls ---------------------------------------

/// `NtCreateTransactionManager` (slot 199).
pub(crate) fn create_transaction_manager(
    rq: &Requestor<'_>,
    tm_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    log_file_name: UserIn<'_, UNICODE_STRING>,
    create_options: u32,
    _commit_strength: u32,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let log_name = log_file_name.capture_unicode_string()?;
    let guid = new_guid();
    let volatile = (create_options & TRANSACTION_MANAGER_VOLATILE) != 0 || log_name.is_empty();
    let (log_backend, initial_cursor) = if volatile {
        (super::TmLogBackend::None, super::LogCursor::default())
    } else {
        super::open_tm_log(rq, &log_name)?
    };
    let tm = create_tm(guid, log_name, volatile, log_backend, initial_cursor)
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    finish_ktm_create(rq, tm, desired_access, oa.as_ref(), tm_handle, register_tm)
}

/// `NtOpenTransactionManager` (slot 305).
pub(crate) fn open_transaction_manager(
    rq: &Requestor<'_>,
    tm_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    log_file_name: UserIn<'_, UNICODE_STRING>,
    tm_identity: UserIn<'_, GUID>,
    _open_options: u32,
) -> NtResult {
    log_file_name.ignore("NtOpenTransactionManager resolves TMs by tm_identity GUID");
    let guid = tm_identity
        .read_opt()?
        .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    let oa_attrs = object_attributes
        .capture_oa()?
        .map_or(0, |oa| oa.attributes());
    let body = find_tm_by_guid(&guid).ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    finish_ktm_open(rq, body, desired_access, oa_attrs, tm_handle)
}

/// `NtQueryInformationTransactionManager` (slot 334).
pub(crate) fn query_information_transaction_manager(
    rq: &Requestor<'_>,
    tm_handle: Handle,
    info_class: u32,
    info_buf: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    const TM_BASIC_INFO: u32 = 0;
    const TM_LOG_INFO: u32 = 1;
    const TM_LOGPATH_INFO: u32 = 2;
    const TM_RECOVERY_INFO: u32 = 4;
    let tm = ref_handle::<TransactionManager, TmQueryInfo>(rq, tm_handle)?;
    let mut payload = Vec::new();
    match info_class {
        TM_BASIC_INFO => {
            // `TRANSACTIONMANAGER_BASIC_INFORMATION`: GUID(16) + VirtualClock(8) = 24 bytes.
            payload.extend_from_slice(&guid_key(&tm.guid));
            payload.extend_from_slice(&tm.virtual_clock.load(Ordering::Acquire).to_le_bytes());
        }
        TM_LOG_INFO => {
            // `TRANSACTIONMANAGER_LOG_INFORMATION`: LogIdentity GUID(16).
            payload.extend_from_slice(&guid_key(&tm.guid));
        }
        TM_LOGPATH_INFO => {
            // `TRANSACTIONMANAGER_LOGPATH_INFORMATION`: LogPathLength(4) + UTF-16 chars.
            let byte_len = u32::try_from(tm.log_file_name.len().saturating_mul(2))
                .map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            payload.extend_from_slice(&byte_len.to_le_bytes());
            for &ch in &tm.log_file_name {
                payload.extend_from_slice(&ch.to_le_bytes());
            }
        }
        TM_RECOVERY_INFO => {
            // `TRANSACTIONMANAGER_RECOVERY_INFORMATION`: LastRecoveredLsn(8).
            let lsn = tm.log_lock.read().last_lsn;
            payload.extend_from_slice(&lsn.to_le_bytes());
        }
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
    drop(tm);
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationTransactionManager` (slot 413).
pub(crate) fn set_information_transaction_manager(
    rq: &Requestor<'_>,
    tm_handle: Handle,
    info_class: u32,
    info_buf: UserInBuf<'_>,
    _info_len: u32,
) -> NtResult {
    info_buf.ignore("NtSetInformationTransactionManager returns STATUS_NOT_IMPLEMENTED");
    let _body = ref_handle::<TransactionManager, TmSetInfo>(rq, tm_handle)?;
    match info_class {
        0..=4 => Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED)),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtRecoverTransactionManager` (slot 363).
///
/// Volatile transaction managers succeed immediately; persistent disk-backed
/// transaction managers replay their WAL log file via [`TransactionManager::recover_log`],
/// restoring `log_offset`, `virtual_clock`, and pending unforgotten enlistments.
pub(crate) fn recover_transaction_manager(rq: &Requestor<'_>, tm_handle: Handle) -> NtResult {
    let body = ref_handle::<TransactionManager, TmRecover>(rq, tm_handle)?;
    NtSuccess::from_status(body.recover_log())
}

/// `NtRollforwardTransactionManager` (slot 385).
pub(crate) fn rollforward_transaction_manager(
    rq: &Requestor<'_>,
    tm_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    let body = ref_handle::<TransactionManager, TmRecover>(rq, tm_handle)?;
    let st = body.recover_log();
    NtSuccess::from_status(st)?;
    if let Some(clk) = tm_virtual_clock.read_opt()? {
        let _ = body.virtual_clock.fetch_max(clk, Ordering::AcqRel);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtRenameTransactionManager` (slot 371): log-file rename requires persistent
/// CLFS log storage.
pub(crate) fn rename_transaction_manager(
    _rq: &Requestor<'_>,
    log_file_name: UserIn<'_, UNICODE_STRING>,
    existing_tm_guid: UserIn<'_, GUID>,
) -> NtResult {
    log_file_name.ignore("NtRenameTransactionManager requires CLFS storage; unimplemented");
    existing_tm_guid.ignore("NtRenameTransactionManager requires CLFS storage; unimplemented");
    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
}

// ---- Resource Manager syscalls ------------------------------------------

/// `NtCreateResourceManager` (slot 189).
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_resource_manager(
    rq: &Requestor<'_>,
    rm_handle: UserOut<'_, Handle>,
    desired_access: u32,
    tm_handle: Handle,
    rm_guid: UserIn<'_, GUID>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    create_options: u32,
    description: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    let tm_body = ref_handle::<TransactionManager, TmCreateRm>(rq, tm_handle)?;
    let guid = rm_guid.read_opt()?.unwrap_or_else(new_guid);
    let oa = object_attributes.capture_oa()?;
    let desc = description.capture_unicode_string()?;
    let rm = create_rm(guid, tm_body, create_options, desc)
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    finish_ktm_create(rq, rm, desired_access, oa.as_ref(), rm_handle, register_rm)
}

/// `NtOpenResourceManager` (slot 298).
pub(crate) fn open_resource_manager(
    rq: &Requestor<'_>,
    rm_handle: UserOut<'_, Handle>,
    desired_access: u32,
    tm_handle: Handle,
    rm_guid: UserIn<'_, GUID>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let tm_body = ref_handle::<TransactionManager, handle::NoAccess>(rq, tm_handle)?;
    let guid = rm_guid
        .read_opt()?
        .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    let oa_attrs = object_attributes
        .capture_oa()?
        .map_or(0, |oa| oa.attributes());
    let found = find_rm_by_guid(&guid, &tm_body);
    drop(tm_body);
    let body = found.ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    finish_ktm_open(rq, body, desired_access, oa_attrs, rm_handle)
}

/// `NtQueryInformationResourceManager` (slot 332).
pub(crate) fn query_information_resource_manager(
    rq: &Requestor<'_>,
    rm_handle: Handle,
    info_class: u32,
    info_buf: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    const RM_BASIC_INFO: u32 = 0;
    const RM_COMPLETION_INFO: u32 = 1;
    let rm = ref_handle::<ResourceManager, RmQueryInfo>(rq, rm_handle)?;
    let mut payload = Vec::new();
    match info_class {
        RM_BASIC_INFO => {
            // `RESOURCEMANAGER_BASIC_INFORMATION`: GUID(16) + DescLen(4) + Desc UTF-16.
            payload.extend_from_slice(&guid_key(&rm.guid));
            let blen = u32::try_from(rm.description.len().saturating_mul(2))
                .map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
            payload.extend_from_slice(&blen.to_le_bytes());
            for &ch in &rm.description {
                payload.extend_from_slice(&ch.to_le_bytes());
            }
        }
        RM_COMPLETION_INFO => {
            payload.resize(16, 0);
        }
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
    drop(rm);
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationResourceManager` (slot 409).
pub(crate) fn set_information_resource_manager(
    rq: &Requestor<'_>,
    rm_handle: Handle,
    info_class: u32,
    info_buf: UserInBuf<'_>,
    _info_len: u32,
) -> NtResult {
    info_buf.ignore("NtSetInformationResourceManager returns STATUS_NOT_IMPLEMENTED");
    let _body = ref_handle::<ResourceManager, RmSetInfo>(rq, rm_handle)?;
    match info_class {
        0 | 1 => Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED)),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtRecoverResourceManager` (slot 362).
pub(crate) fn recover_resource_manager(rq: &Requestor<'_>, rm_handle: Handle) -> NtResult {
    let body = ref_handle::<ResourceManager, RmRecover>(rq, rm_handle)?;
    NtSuccess::from_status(ResourceManager::recover(body))
}

/// `NtGetNotificationResourceManager` (slot 250).
#[allow(clippy::too_many_arguments)]
pub(crate) fn get_notification_resource_manager(
    rq: &Requestor<'_>,
    rm_handle: Handle,
    mut transaction_notification: UserOutBuf<'_>,
    notification_length: u32,
    timeout: UserIn<'_, i64>,
    return_length: UserOut<'_, u32>,
    _async_flag: u32,
    _async_context: usize,
) -> NtResult {
    // `TRANSACTION_NOTIFICATION` header is 32 bytes:
    // +0: TransactionKey (PVOID, 8)
    // +8: TransactionNotification (u32, 4)
    // +12: pad (4)
    // +16: TmVirtualClock (i64, 8)
    // +24: ArgumentLength (u32, 4)
    // +28: pad (4)
    const HDR_SIZE: usize = 32;
    let to = timeout.read_opt()?;
    let rm = ref_handle::<ResourceManager, RmGetNotification>(rq, rm_handle)?;
    let abs_deadline_interrupt: Option<u64> = match to {
        None => None,
        Some(0) => Some(0),
        Some(v) if v < 0 => Some(kcore::time::interrupt_time().saturating_add(v.unsigned_abs())),
        Some(_) => None,
    };
    let n = loop {
        if let Some(n) = rm.state.lock().notifications.pop_front() {
            break n;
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
            break n;
        }
        let step_to = match (to, abs_deadline_interrupt) {
            (None, _) => None,
            (Some(0), _) => return Ok(NtSuccess::TIMEOUT),
            (Some(v), None) => Some(v),
            (Some(_), Some(due)) => {
                let now = kcore::time::interrupt_time();
                if now >= due {
                    return Ok(NtSuccess::TIMEOUT);
                }
                Some(
                    due.saturating_sub(now)
                        .min(i64::MAX as u64)
                        .cast_signed()
                        .wrapping_neg(),
                )
            }
        };
        let wst = rm.wait_notify(step_to, rq.mode());
        if wst == kcore::wait::STATUS_TIMEOUT {
            return Ok(NtSuccess::TIMEOUT);
        }
        if wst != 0 {
            return NtSuccess::from_status(wst as NTSTATUS);
        }
    };
    let requeue = |n| {
        rm.state.lock().notifications.push_front(n);
        rm.signal_notify();
    };
    let total = HDR_SIZE.saturating_add(n.argument.len());
    let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
    if let Err(st) = return_length.write_opt(total_u32) {
        requeue(n);
        return Err(st);
    }
    if (notification_length as usize) < total {
        // Re-queue at head so the caller can retry with a larger buffer.
        requeue(n);
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    // Keep `rm` alive across serialization and copy-out so an OOM or user
    // copy fault re-queues `n` at the front instead of silently dropping it.
    let Ok(mut out) = crate::rt::try_vec_with_capacity::<u8>(total) else {
        requeue(n);
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    out.extend_from_slice(&(n.transaction_key as u64).to_le_bytes());
    out.extend_from_slice(&n.notification.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&n.virtual_clock.to_le_bytes());
    let arg_len = u32::try_from(n.argument.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&arg_len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&n.argument);
    if let Err(st) = transaction_notification.copy_from_slice(&out) {
        requeue(n);
        return Err(st);
    }
    drop(rm);
    Ok(NtSuccess::SUCCESS)
}

// ---- Transaction syscalls -----------------------------------------------

/// `NtCreateTransaction` (slot 198).
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_transaction(
    rq: &Requestor<'_>,
    tx_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    uow: UserIn<'_, GUID>,
    tm_handle: Handle,
    _create_options: u32,
    isolation_level: u32,
    isolation_flags: u32,
    timeout: UserIn<'_, i64>,
    description: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    let tm_body = if tm_handle.is_null() {
        None
    } else {
        let b = ref_handle::<TransactionManager, TmBindTransaction>(rq, tm_handle)?;
        // Reject new transactions on a persistent TM until initial
        // log recovery (`NtRecoverTransactionManager`) brings it online.
        if !b.is_online() {
            return Err(nk_ntabi::nt_err!(STATUS_TRANSACTIONMANAGER_NOT_ONLINE));
        }
        Some(b)
    };
    let guid = uow.read_opt()?.unwrap_or_else(new_guid);
    let oa = object_attributes.capture_oa()?;
    let to_val = timeout.read_opt()?.unwrap_or(0);
    let desc = description.capture_unicode_string()?;
    let tx = create_tx(
        guid,
        tm_body,
        isolation_level,
        isolation_flags,
        to_val,
        desc,
    )
    .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    finish_ktm_create(rq, tx, desired_access, oa.as_ref(), tx_handle, register_tx)
}

/// `NtOpenTransaction` (slot 304).
pub(crate) fn open_transaction(
    rq: &Requestor<'_>,
    tx_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    uow: UserIn<'_, GUID>,
    _tm_handle: Handle,
) -> NtResult {
    let guid = uow
        .read_opt()?
        .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    let oa_attrs = object_attributes
        .capture_oa()?
        .map_or(0, |oa| oa.attributes());
    let body = find_tx_by_guid(&guid).ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    finish_ktm_open(rq, body, desired_access, oa_attrs, tx_handle)
}

/// `NtCommitTransaction` (slot 153).
pub(crate) fn commit_transaction(rq: &Requestor<'_>, tx_handle: Handle, wait: u8) -> NtResult {
    let tx = ref_handle::<Transaction, TxCommit>(rq, tx_handle)?;
    let freeze_st = wait_until_thawed(rq.mode());
    if freeze_st != STATUS_SUCCESS {
        return NtSuccess::from_status(freeze_st);
    }
    let res = tx.state.lock().machine.begin_commit();
    match res {
        Ok(actions) => kcore::seh::drop_on_unwind(tx, |tx| {
            let dst = tx.dispatch_actions(actions);
            if let Err(err) = NtSuccess::from_status(dst) {
                Err(err)
            } else if wait != 0 {
                let wst = tx.wait_done(rq.mode());
                if wst != 0 {
                    NtSuccess::from_status(wst as NTSTATUS)
                } else {
                    let outcome = tx.state.lock().machine.outcome();
                    if outcome == nk_transaction::state::Outcome::Aborted {
                        Err(nk_ntabi::nt_err!(STATUS_TRANSACTION_ALREADY_ABORTED))
                    } else {
                        Ok(NtSuccess::SUCCESS)
                    }
                }
            } else {
                Ok(NtSuccess::SUCCESS)
            }
        }),
        Err(e) => Err(tx_err_status(e)),
    }
}

/// `NtRollbackTransaction` (slot 384).
pub(crate) fn rollback_transaction(rq: &Requestor<'_>, tx_handle: Handle, wait: u8) -> NtResult {
    let tx = ref_handle::<Transaction, TxRollback>(rq, tx_handle)?;
    let res = tx.state.lock().machine.begin_rollback();
    match res {
        Ok(actions) => kcore::seh::drop_on_unwind(tx, |tx| {
            let dst = tx.dispatch_actions(actions);
            if let Err(err) = NtSuccess::from_status(dst) {
                Err(err)
            } else if wait != 0 {
                let wst = tx.wait_done(rq.mode());
                if wst != 0 {
                    NtSuccess::from_status(wst as NTSTATUS)
                } else {
                    Ok(NtSuccess::SUCCESS)
                }
            } else {
                Ok(NtSuccess::SUCCESS)
            }
        }),
        Err(e) => Err(tx_err_status(e)),
    }
}

/// `NtCreateRegistryTransaction` (slot 188): create a lightweight registry
/// transaction backed by a KTM `Transaction` object (`NetSetupSvc.dll`).
pub(crate) fn create_registry_transaction<'s>(
    rq: &'s Requestor<'s>,
    tx_handle: UserOut<'s, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    create_options: u32,
) -> NtResult {
    let eff_access = if desired_access == 0 {
        use crate::object::handle::Right;
        TxCommit::MASK | TxRollback::MASK | TxQueryInfo::MASK
    } else {
        desired_access
    };
    create_transaction(
        rq,
        tx_handle,
        eff_access,
        object_attributes,
        UserIn::null(rq),
        Handle::NULL,
        create_options,
        0,
        0,
        UserIn::null(rq),
        UserIn::null(rq),
    )
}

/// `NtOpenRegistryTransaction` (slot 297): open a named lightweight registry
/// transaction.
pub(crate) fn open_registry_transaction<'s>(
    rq: &'s Requestor<'s>,
    tx_handle: UserOut<'s, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
) -> NtResult {
    open_transaction(
        rq,
        tx_handle,
        desired_access,
        object_attributes,
        UserIn::null(rq),
        Handle::NULL,
    )
}

/// `NtCommitRegistryTransaction` (slot 152): commit a lightweight registry
/// transaction synchronously.
pub(crate) fn commit_registry_transaction(
    rq: &Requestor<'_>,
    tx_handle: Handle,
    _flags: u32,
) -> NtResult {
    commit_transaction(rq, tx_handle, 1)
}

/// `NtRollbackRegistryTransaction` (slot 383): roll back a lightweight
/// registry transaction synchronously.
pub(crate) fn rollback_registry_transaction(
    rq: &Requestor<'_>,
    tx_handle: Handle,
    _flags: u32,
) -> NtResult {
    rollback_transaction(rq, tx_handle, 1)
}

/// `NtQueryInformationTransaction` (slot 333).
pub(crate) fn query_information_transaction(
    rq: &Requestor<'_>,
    tx_handle: Handle,
    info_class: u32,
    info_buf: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    const TX_BASIC_INFO: u32 = 0;
    const TX_PROPERTIES_INFO: u32 = 1;
    let tx = ref_handle::<Transaction, TxQueryInfo>(rq, tx_handle)?;
    let mut payload = Vec::new();
    {
        let s = tx.state.lock();
        let state_val = s.machine.tx_state() as u32;
        let outcome_val = s.machine.outcome() as u32;
        match info_class {
            TX_BASIC_INFO => {
                // `TRANSACTION_BASIC_INFORMATION`: GUID(16) + State(4) + Outcome(4) = 24 bytes.
                payload.extend_from_slice(&guid_key(&tx.guid));
                payload.extend_from_slice(&state_val.to_le_bytes());
                payload.extend_from_slice(&outcome_val.to_le_bytes());
            }
            TX_PROPERTIES_INFO => {
                // `TRANSACTION_PROPERTIES_INFORMATION`:
                // IsolationLevel(4) + IsolationFlags(4) + Timeout(8) + Outcome(4) + DescLen(4) + Desc.
                payload.extend_from_slice(&tx.isolation_level.to_le_bytes());
                payload.extend_from_slice(&tx.isolation_flags.to_le_bytes());
                payload.extend_from_slice(&s.timeout.to_le_bytes());
                payload.extend_from_slice(&outcome_val.to_le_bytes());
                let dlen = u32::try_from(s.description.len().saturating_mul(2))
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
                payload.extend_from_slice(&dlen.to_le_bytes());
                for &ch in &s.description {
                    payload.extend_from_slice(&ch.to_le_bytes());
                }
            }
            _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
        }
    }
    drop(tx);
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationTransaction` (slot 412).
///
/// Implements `TransactionPropertiesInformation` (updating timeout and
/// description); returns `STATUS_INVALID_INFO_CLASS` or `STATUS_NOT_IMPLEMENTED`
/// for unsupported classes.
pub(crate) fn set_information_transaction(
    rq: &Requestor<'_>,
    tx_handle: Handle,
    info_class: u32,
    info_buf: UserInBuf<'_>,
    info_len: u32,
) -> NtResult {
    const TX_PROPERTIES_INFO: u32 = 1;
    const TX_PROPS_HEADER: usize = 24;
    let tx = ref_handle::<Transaction, TxSetInfo>(rq, tx_handle)?;
    match info_class {
        TX_PROPERTIES_INFO => {
            if info_buf.is_null() || (info_len as usize) < TX_PROPS_HEADER || info_len > 64 * 1024 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let bytes = info_buf.capture_bytes(info_len as usize)?;
            let Some(to_b) = bytes.get(8..16) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            let Some(dl_b) = bytes.get(20..24) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            let new_timeout = i64::from_le_bytes(
                to_b.try_into()
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?,
            );
            let desc_len = u32::from_le_bytes(
                dl_b.try_into()
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?,
            ) as usize;
            let Some(end) = TX_PROPS_HEADER.checked_add(desc_len) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            if (desc_len & 1) != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let Some(desc_slice) = bytes.get(TX_PROPS_HEADER..end) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            let new_desc: Vec<u16> = desc_slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&b| u16::from_le_bytes(b))
                .collect();
            let mut s = tx.state.lock();
            s.timeout = new_timeout;
            s.description = new_desc;
            Ok(NtSuccess::SUCCESS)
        }
        0 | 2..=4 => Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED)),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtEnumerateTransactionObject` (slot 225).
pub(crate) fn enumerate_transaction_object(
    rq: &Requestor<'_>,
    root_object_handle: Handle,
    query_type: u32,
    mut object_cursor: UserOutBuf<'_>,
    cursor_length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    // `KTMOBJECT_CURSOR`: LastQuery GUID(16) + ObjectIdCount(4) + ObjectIds[N].
    const SE_BACKUP_PRIVILEGE: nk_ntabi::se::LUID = nk_ntabi::se::LUID {
        LowPart: 17,
        HighPart: 0,
    };
    let guids: Vec<[u8; 16]> = match query_type {
        0 => {
            // Enumerate transactions (optionally scoped to a TM handle).
            let tm_filter = if !root_object_handle.is_null() {
                Some(ref_handle::<TransactionManager, TmQueryInfo>(
                    rq,
                    root_object_handle,
                )?)
            } else {
                if rq.is_user() && !crate::security::access::has_privilege(SE_BACKUP_PRIVILEGE, rq)
                {
                    return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
                }
                None
            };
            enumerate_tx_guids(tm_filter.as_ref())
        }
        1 => {
            // Enumerate transaction managers (global; requires null root handle
            // and SeBackupPrivilege for UserMode callers).
            if !root_object_handle.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if rq.is_user() && !crate::security::access::has_privilege(SE_BACKUP_PRIVILEGE, rq) {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            enumerate_tm_guids()
        }
        2 => {
            // Enumerate resource managers scoped to a TM handle.
            let tm_body = ref_handle::<TransactionManager, TmQueryInfo>(rq, root_object_handle)?;
            enumerate_rm_guids(&tm_body)
        }
        3 => {
            // Enumerate enlistments scoped to an RM handle.
            let rm_body = ref_handle::<ResourceManager, RmQueryInfo>(rq, root_object_handle)?;
            enumerate_en_guids(&rm_body)
        }
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
    };
    let needed = 20usize.saturating_add(guids.len().saturating_mul(16));
    let needed_u32 =
        u32::try_from(needed).map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
    return_length.write_opt(needed_u32)?;
    if (cursor_length as usize) < 20 {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    let max_fit = (cursor_length as usize).saturating_sub(20) >> 4;
    let emit = guids.len().min(max_fit);
    let Ok(mut out) =
        crate::rt::try_vec_with_capacity::<u8>(20usize.saturating_add(emit.saturating_mul(16)))
    else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    out.extend_from_slice(&[0u8; 16]);
    let emit_u32 = u32::try_from(emit).map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
    out.extend_from_slice(&emit_u32.to_le_bytes());
    for g in guids.iter().take(emit) {
        out.extend_from_slice(g);
    }
    object_cursor.copy_from_slice(&out)?;
    if emit == 0 {
        Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES))
    } else {
        Ok(NtSuccess::SUCCESS)
    }
}

/// `NtFreezeTransactions` (slot 239).
pub(crate) fn freeze_transactions_svc(
    rq: &Requestor<'_>,
    freeze_timeout: UserIn<'_, i64>,
    thaw_timeout: UserIn<'_, i64>,
) -> NtResult {
    freeze_timeout.ignore("NK freezes transactions immediately without a wait timeout");
    const SE_BACKUP_PRIVILEGE: nk_ntabi::se::LUID = nk_ntabi::se::LUID {
        LowPart: 17,
        HighPart: 0,
    };
    if rq.is_user() && !crate::security::access::has_privilege(SE_BACKUP_PRIVILEGE, rq) {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    let thaw_opt = thaw_timeout.read_opt()?;
    freeze_transactions(thaw_opt, rq.is_user());
    Ok(NtSuccess::SUCCESS)
}

/// `NtThawTransactions` (slot 450).
pub(crate) fn thaw_transactions(rq: &Requestor<'_>) -> NtResult {
    const SE_BACKUP_PRIVILEGE: nk_ntabi::se::LUID = nk_ntabi::se::LUID {
        LowPart: 17,
        HighPart: 0,
    };
    if rq.is_user() && !crate::security::access::has_privilege(SE_BACKUP_PRIVILEGE, rq) {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    NtSuccess::from_status(super::thaw_transactions())
}

// ---- Enlistment syscalls ------------------------------------------------

/// `NtCreateEnlistment` (slot 169).
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_enlistment(
    rq: &Requestor<'_>,
    en_handle: UserOut<'_, Handle>,
    desired_access: u32,
    rm_handle: Handle,
    tx_handle: Handle,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    create_options: u32,
    notification_mask: u32,
    enlistment_key: UserVa,
) -> NtResult {
    let rm_body = ref_handle::<ResourceManager, RmEnlist>(rq, rm_handle)?;
    let tx_body = ref_handle::<Transaction, TxEnlist>(rq, tx_handle)?;
    let oa = object_attributes.capture_oa()?;
    let pending = create_enlistment_handle(
        &rm_body,
        &tx_body,
        desired_access,
        oa.as_ref(),
        create_options,
        notification_mask,
        enlistment_key.addr(),
        rq,
    )?;
    drop(tx_body);
    drop(rm_body);
    pending.publish_to(en_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtOpenEnlistment` (slot 284).
pub(crate) fn open_enlistment(
    rq: &Requestor<'_>,
    en_handle: UserOut<'_, Handle>,
    desired_access: u32,
    rm_handle: Handle,
    en_guid: UserIn<'_, GUID>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let rm_body = ref_handle::<ResourceManager, handle::NoAccess>(rq, rm_handle)?;
    let guid = en_guid
        .read_opt()?
        .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    let oa_attrs = object_attributes
        .capture_oa()?
        .map_or(0, |oa| oa.attributes());
    let found = find_en_by_guid(&guid, &rm_body);
    drop(rm_body);
    let body = found.ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))?;
    finish_ktm_open(rq, body, desired_access, oa_attrs, en_handle)
}

/// `NtQueryInformationEnlistment` (slot 329).
pub(crate) fn query_information_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    info_class: u32,
    info_buf: UserOutBuf<'_>,
    info_len: u32,
    return_len: UserOut<'_, u32>,
) -> NtResult {
    const EN_BASIC_INFO: u32 = 0;
    const EN_RECOVERY_INFO: u32 = 1;
    let en = ref_handle::<Enlistment, EnQueryInfo>(rq, en_handle)?;
    let mut payload = Vec::new();
    match info_class {
        EN_BASIC_INFO => {
            // `ENLISTMENT_BASIC_INFORMATION`: EnlistmentId(16) + TransactionId(16) + RmId(16) = 48B.
            payload.extend_from_slice(&guid_key(&en.guid));
            payload.extend_from_slice(&guid_key(&en.tx_guid));
            payload.extend_from_slice(&guid_key(&en.rm_guid()));
        }
        EN_RECOVERY_INFO => {
            let st = en.state.lock();
            payload.extend_from_slice(&st.recovery_info);
        }
        _ => return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
    drop(en);
    write_query_payload(&payload, info_buf, info_len, return_len)
}

/// `NtSetInformationEnlistment` (slot 406).
pub(crate) fn set_information_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    info_class: u32,
    info_buf: UserInBuf<'_>,
    info_len: u32,
) -> NtResult {
    const EN_RECOVERY_INFO: u32 = 1;
    let body = ref_handle::<Enlistment, EnSetInfo>(rq, en_handle)?;
    match info_class {
        EN_RECOVERY_INFO => {
            if info_buf.is_null() || info_len > 64 * 1024 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let bytes = info_buf.capture_bytes(info_len as usize)?;
            NtSuccess::from_status(body.set_recovery_info(bytes))
        }
        0 => Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED)),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// Shared helper for `Nt{PrePrepare,Prepare,Commit,Rollback}Complete`,
/// `NtRollbackEnlistment`, and `NtReadOnlyEnlistment`.
fn enlistment_handle_op<R: handle::Right<Enlistment>>(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
    op: EnlistmentOp,
) -> NtResult {
    let clk_opt = tm_virtual_clock.read_opt()?;
    let body = ref_handle::<Enlistment, R>(rq, en_handle)?;
    NtSuccess::from_status(kcore::seh::drop_on_unwind(body, |body| {
        body.complete(op, clk_opt)
    }))
}

/// `NtPrePrepareComplete` (slot 307).
pub(crate) fn pre_prepare_complete(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    enlistment_handle_op::<EnSubordinateRights>(
        rq,
        en_handle,
        tm_virtual_clock,
        EnlistmentOp::PrePrepare,
    )
}

/// `NtPrepareComplete` (slot 309).
pub(crate) fn prepare_complete(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    enlistment_handle_op::<EnSubordinateRights>(
        rq,
        en_handle,
        tm_virtual_clock,
        EnlistmentOp::Prepare,
    )
}

/// `NtCommitComplete` (slot 150).
pub(crate) fn commit_complete(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    enlistment_handle_op::<EnSubordinateRights>(
        rq,
        en_handle,
        tm_virtual_clock,
        EnlistmentOp::Commit,
    )
}

/// `NtRollbackComplete` (slot 381).
pub(crate) fn rollback_complete(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    enlistment_handle_op::<EnSubordinateRights>(
        rq,
        en_handle,
        tm_virtual_clock,
        EnlistmentOp::Rollback,
    )
}

/// `NtRollbackEnlistment` (slot 382).
pub(crate) fn rollback_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    enlistment_handle_op::<EnSubordinateRights>(
        rq,
        en_handle,
        tm_virtual_clock,
        EnlistmentOp::RollbackEnlistment,
    )
}

/// `NtReadOnlyEnlistment` (slot 360).
pub(crate) fn read_only_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    enlistment_handle_op::<EnSubordinateRights>(
        rq,
        en_handle,
        tm_virtual_clock,
        EnlistmentOp::ReadOnly,
    )
}

/// `NtSinglePhaseReject` (slot 439): single-phase commit optimization is not
/// implemented; validate handle and rights and report `STATUS_NOT_IMPLEMENTED`.
pub(crate) fn single_phase_reject(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    tm_virtual_clock.ignore("NtSinglePhaseReject returns STATUS_NOT_IMPLEMENTED");
    let _body = ref_handle::<Enlistment, EnSubordinateRights>(rq, en_handle)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
}

/// `NtRecoverEnlistment` (slot 361).
pub(crate) fn recover_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    enlistment_key: UserVa,
) -> NtResult {
    enlistment_key.ignore("enlistment key is retained from creation; recovery uses handle state");
    let body = ref_handle::<Enlistment, EnRecover>(rq, en_handle)?;
    NtSuccess::from_status(kcore::seh::drop_on_unwind(body, |body| {
        body.request_outcome()
    }))
}

/// `NtPrePrepareEnlistment` (slot 308): superior-TM pre-prepare initiation is
/// not implemented; validate handle and superior rights honestly.
pub(crate) fn pre_prepare_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    tm_virtual_clock.ignore("NtPrePrepareEnlistment returns STATUS_NOT_IMPLEMENTED");
    let _body = ref_handle::<Enlistment, EnSuperiorRights>(rq, en_handle)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
}

/// `NtPrepareEnlistment` (slot 310): superior-TM prepare initiation is not
/// implemented; validate handle and superior rights honestly.
pub(crate) fn prepare_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    tm_virtual_clock.ignore("NtPrepareEnlistment returns STATUS_NOT_IMPLEMENTED");
    let _body = ref_handle::<Enlistment, EnSuperiorRights>(rq, en_handle)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
}

/// `NtCommitEnlistment` (slot 151): superior-TM commit initiation is not
/// implemented; validate handle and superior rights honestly.
pub(crate) fn commit_enlistment(
    rq: &Requestor<'_>,
    en_handle: Handle,
    tm_virtual_clock: UserIn<'_, i64>,
) -> NtResult {
    tm_virtual_clock.ignore("NtCommitEnlistment returns STATUS_NOT_IMPLEMENTED");
    let _body = ref_handle::<Enlistment, EnSuperiorRights>(rq, en_handle)?;
    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
}
