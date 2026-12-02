//! KTM system calls (`Nt*TransactionManager`, `Nt*ResourceManager`,
//! `Nt*Transaction`, `Nt*Enlistment`, `Nt*Complete`, `NtFreeze/ThawTransactions`).

#![allow(non_snake_case)]

use super::{
    Enlistment, ResourceManager, RmInner, TM_REGISTRY, TmInner, Transaction, TransactionManager,
    TxInner, dispatch_actions, freeze_transactions, guid_key, new_guid, thaw_transactions,
    tx_err_status, wait_until_thawed,
};
use crate::ke::{self, Rank, SpinLock};
use crate::ob::{handle, object};
use crate::svc::capture;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use nk_ntabi::etw::GUID;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;
use nk_tm::state::TransactionMachine;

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
/// KTM object `body`, open its creation handle, consume the caller's creation
/// reference on `body`, and write the handle to `out_handle` (closing in the
/// caller's handle table on copy fault) (`SEC-5`).
///
/// # Safety
/// `body` is a newly created referenced KTM object; `explicit_sd` and
/// `out_handle` satisfy `mode`.
#[allow(clippy::too_many_arguments)]
unsafe fn finish_ktm_create(
    body: *mut u8,
    ty: &'static object::ObjectType,
    desired_access: u32,
    oa_attrs: u32,
    explicit_sd: *const c_void,
    mode: i8,
    out_handle: *mut *mut c_void,
    publish: impl FnOnce(),
) -> NTSTATUS {
    // SAFETY: `body` is owned by `ob` until consumed or dropped on error.
    let ob = unsafe { object::ObRef::adopt(body) };
    // SAFETY: `explicit_sd` satisfies `mode`.
    match unsafe {
        crate::se::assign_created_sd_with_parent(
            None,
            explicit_sd,
            false,
            ty.generic_mapping(),
            mode,
        )
    } {
        Ok(Some(sd_bytes)) => {
            // SAFETY: `ob` keeps `body` alive.
            if !unsafe { crate::ob::security::set(ob.body(), &sd_bytes) } {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
        }
        Ok(None) => {}
        Err(st) => return st,
    }
    // Publish into `TM_REGISTRY` only AFTER `ob::security::set` succeeds (`TM-3`).
    publish();
    // SAFETY: `ob` keeps `body` alive while opening the handle.
    let h = match unsafe { open_ktm_handle(ob.body(), ty, desired_access, oa_attrs, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    drop(ob);
    // SAFETY: per caller contract.
    if let Err(st) = unsafe {
        capture::write(
            out_handle,
            core::ptr::with_exposed_provenance_mut(h as usize),
            mode,
        )
    } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// Enforce `ob::check_access` on an existing KTM object `body`, open a handle
/// with the granted access mask, consume the caller's lookup reference on
/// `body`, and write the handle to `out_handle` (`SEC-5`).
///
/// # Safety
/// `body` is a live referenced KTM object; `out_handle` satisfies `mode`.
unsafe fn finish_ktm_open(
    body: *mut u8,
    ty: &'static object::ObjectType,
    desired_access: u32,
    oa_attrs: u32,
    mode: i8,
    out_handle: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: `ob` owns the lookup reference on `body`.
    let ob = unsafe { object::ObRef::adopt(body) };
    let force_check = (oa_attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0;
    // SAFETY: `ob` keeps `body` alive.
    let granted =
        match unsafe { crate::ob::check_access(ob.body(), desired_access, mode, force_check) } {
            Ok(g) => g,
            Err(st) => return st,
        };
    // SAFETY: `ob` keeps `body` alive while opening the handle.
    let h = match unsafe { open_ktm_handle(ob.body(), ty, granted, oa_attrs, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    drop(ob);
    // SAFETY: per caller contract.
    if let Err(st) = unsafe {
        capture::write(
            out_handle,
            core::ptr::with_exposed_provenance_mut(h as usize),
            mode,
        )
    } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// Open a handle for `body` respecting `mode` and `OBJECT_ATTRIBUTES.Attributes`.
///
/// # Safety
/// `body` is a live kernel object body.
unsafe fn open_ktm_handle(
    body: *mut u8,
    ty: &'static object::ObjectType,
    desired_access: u32,
    oa_attrs: u32,
    mode: i8,
) -> Result<u64, NTSTATUS> {
    let kernel_handle = handle::is_kernel_handle_open(mode, oa_attrs);
    let h_attrs = nk_ob::handles::Attributes {
        inherit: (oa_attrs & nk_ntabi::ob::OBJ_INHERIT) != 0,
        protect_from_close: false,
    };
    let access = ty.resolve_access(desired_access);
    // SAFETY: per caller contract.
    unsafe { handle::open_with(body, access, h_attrs, kernel_handle) }
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
}

/// Reference a KTM object from a handle, verifying its expected `ObjectType`
/// and operation-specific `desired_access` mask.
fn ref_handle(
    h: *mut c_void,
    ty: &'static object::ObjectType,
    desired_access: u32,
    mode: i8,
) -> Result<*mut u8, NTSTATUS> {
    let mut ptr = core::ptr::null_mut();
    // SAFETY: `ty` is a static `ObjectType`; `ptr` is local.
    let st = unsafe {
        handle::ObReferenceObjectByHandle(
            h,
            desired_access,
            ty,
            mode,
            &raw mut ptr,
            core::ptr::null_mut(),
        )
    };
    if !nt_success(st) {
        return Err(st);
    }
    Ok(ptr.cast::<u8>())
}

/// Capture an optional `UNICODE_STRING` into a `Vec<u16>` via the canonical
/// `svc::capture::capture_unicode_string` helper (`ARCH-C5`).
///
/// # Safety
/// `us` is null or satisfies `mode`.
unsafe fn capture_opt_unicode(us: *const UNICODE_STRING, mode: i8) -> Result<Vec<u16>, NTSTATUS> {
    // SAFETY: per caller contract.
    unsafe { capture::capture_unicode_string(us, mode) }
}

// ---- Transaction Manager syscalls ---------------------------------------

/// `NtCreateTransactionManager` (slot 199).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateTransactionManager(
    tm_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    log_file_name: *const UNICODE_STRING,
    create_options: u32,
    _commit_strength: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (oa_attrs, explicit_sd) = if object_attributes.is_null() {
        (0, core::ptr::null())
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => (oa.attributes, oa.security_descriptor.cast_const()),
            Ok(None) => (0, core::ptr::null()),
            Err(st) => return st,
        }
    };
    // SAFETY: per caller contract.
    let log_name = match unsafe { capture_opt_unicode(log_file_name, mode) } {
        Ok(v) => v,
        Err(st) => return st,
    };
    let Some(body) = object::create(&object::TM_TYPE, size_of::<TransactionManager>()) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let guid = new_guid();
    let tm = body.cast::<TransactionManager>();
    // SAFETY: fresh pool storage owned exclusively by us.
    unsafe {
        tm.write(TransactionManager {
            guid,
            volatile: (create_options & TRANSACTION_MANAGER_VOLATILE) != 0 || log_name.is_empty(),
            virtual_clock: AtomicI64::new(0),
            log_offset: AtomicU64::new(0),
            persisted_pins: AtomicUsize::new(0),
            log_file_name: log_name,
            log_lock: crate::ex::pushlock::PushLock::ranked(
                crate::ex::pushlock::PassiveRank::TmLog,
                (),
            ),
            state: SpinLock::new(
                Rank::TmManager,
                TmInner {
                    recovered: false,
                    rms: Vec::new(),
                    recovered_enlistments: Vec::new(),
                },
            ),
        });
    }
    // SAFETY: `body` is a live KTM object; `explicit_sd` and `tm_handle` satisfy `mode`.
    unsafe {
        finish_ktm_create(
            body,
            &object::TM_TYPE,
            desired_access,
            oa_attrs,
            explicit_sd,
            mode,
            tm_handle,
            || {
                TM_REGISTRY.lock().tms.insert(guid_key(&guid), body.addr());
            },
        )
    }
}

/// `NtOpenTransactionManager` (slot 305).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenTransactionManager(
    tm_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    _log_file_name: *const UNICODE_STRING,
    tm_identity: *const GUID,
    _open_options: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if tm_identity.is_null() {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    // SAFETY: per caller contract.
    let guid = match unsafe { capture::read(tm_identity, mode) } {
        Ok(g) => g,
        Err(st) => return st,
    };
    let oa_attrs = if object_attributes.is_null() {
        0
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => oa.attributes,
            Ok(None) => 0,
            Err(st) => return st,
        }
    };
    let found = {
        let reg = TM_REGISTRY.lock();
        reg.tms.get(&guid_key(&guid)).copied().and_then(|addr| {
            let p = core::ptr::with_exposed_provenance_mut::<u8>(addr);
            // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
            unsafe { object::try_reference(p) }.then_some(p)
        })
    };
    let Some(body) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    // SAFETY: `body` is a live referenced KTM object; `tm_handle` satisfies `mode`.
    unsafe {
        finish_ktm_open(
            body,
            &object::TM_TYPE,
            desired_access,
            oa_attrs,
            mode,
            tm_handle,
        )
    }
}

/// `NtQueryInformationTransactionManager` (slot 334).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationTransactionManager(
    tm_handle: *mut c_void,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NTSTATUS {
    const TM_BASIC_INFO: u32 = 0;
    const TM_LOG_INFO: u32 = 1;
    const TM_LOGPATH_INFO: u32 = 2;
    const TM_RECOVERY_INFO: u32 = 4;
    let mode = capture::mode();
    let body = match ref_handle(
        tm_handle,
        &object::TM_TYPE,
        TRANSACTIONMANAGER_QUERY_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let tm = body.cast::<TransactionManager>();
    let mut payload = Vec::new();
    // SAFETY: `tm` is live and referenced.
    let st = unsafe {
        match info_class {
            TM_BASIC_INFO => {
                // `TRANSACTIONMANAGER_BASIC_INFORMATION`: GUID(16) + VirtualClock(8) = 24 bytes.
                payload.extend_from_slice(&guid_key(&(*tm).guid));
                payload
                    .extend_from_slice(&(*tm).virtual_clock.load(Ordering::Acquire).to_le_bytes());
                STATUS_SUCCESS
            }
            TM_LOG_INFO => {
                // `TRANSACTIONMANAGER_LOG_INFORMATION`: LogIdentity GUID(16).
                payload.extend_from_slice(&guid_key(&(*tm).guid));
                STATUS_SUCCESS
            }
            TM_LOGPATH_INFO => {
                // `TRANSACTIONMANAGER_LOGPATH_INFORMATION`: LogPathLength(4) + UTF-16 chars.
                let byte_len = ((*tm).log_file_name.len() * 2) as u32;
                payload.extend_from_slice(&byte_len.to_le_bytes());
                for &ch in &(*tm).log_file_name {
                    payload.extend_from_slice(&ch.to_le_bytes());
                }
                STATUS_SUCCESS
            }
            TM_RECOVERY_INFO => {
                // `TRANSACTIONMANAGER_RECOVERY_INFORMATION`: LastRecoveredLsn(8).
                let lsn = (*tm).log_offset.load(Ordering::Acquire);
                payload.extend_from_slice(&lsn.to_le_bytes());
                STATUS_SUCCESS
            }
            _ => STATUS_INVALID_INFO_CLASS,
        }
    };
    // SAFETY: drop temporary handle reference.
    unsafe { object::dereference(body) };
    if !nt_success(st) {
        return st;
    }
    if !return_len.is_null() {
        // SAFETY: per caller contract.
        if let Err(s) = unsafe { capture::write(return_len, payload.len() as u32, mode) } {
            return s;
        }
    }
    if (info_len as usize) < payload.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: per caller contract.
    if let Err(s) = unsafe { capture::copy_to_caller(info_buf, &payload, mode) } {
        return s;
    }
    STATUS_SUCCESS
}

/// `NtSetInformationTransactionManager` (slot 413).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationTransactionManager(
    tm_handle: *mut c_void,
    info_class: u32,
    _info_buf: *const u8,
    _info_len: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        tm_handle,
        &object::TM_TYPE,
        TRANSACTIONMANAGER_SET_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: release reference.
    unsafe { object::dereference(body) };
    match info_class {
        0..=4 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtRecoverTransactionManager` (slot 363).
///
/// Volatile transaction managers succeed immediately; persistent disk-backed
/// transaction managers replay their WAL log file via [`super::recover_log`],
/// restoring `log_offset`, `virtual_clock`, and pending unforgotten enlistments.
///
/// # Safety
/// `tm_handle` is a valid TM handle.
pub unsafe extern "C" fn NtRecoverTransactionManager(tm_handle: *mut c_void) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        tm_handle,
        &object::TM_TYPE,
        TRANSACTIONMANAGER_RECOVER,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let tm = body.cast::<TransactionManager>();
    // SAFETY: `tm` is live and referenced at `PASSIVE_LEVEL`.
    let st = unsafe { super::recover_log(tm) };
    // SAFETY: release reference.
    unsafe { object::dereference(body) };
    st
}

/// `NtRollforwardTransactionManager` (slot 385).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRollforwardTransactionManager(
    tm_handle: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        tm_handle,
        &object::TM_TYPE,
        TRANSACTIONMANAGER_RECOVER,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let tm = body.cast::<TransactionManager>();
    // SAFETY: `tm` is live and referenced at `PASSIVE_LEVEL`.
    let st = unsafe { super::recover_log(tm) };
    if !nt_success(st) {
        // SAFETY: release reference.
        unsafe { object::dereference(body) };
        return st;
    }
    if !tm_virtual_clock.is_null() {
        // SAFETY: per caller contract.
        match unsafe { capture::read(tm_virtual_clock, mode) } {
            Ok(clk) => {
                // SAFETY: `tm` is live.
                unsafe {
                    let _ = (*tm).virtual_clock.fetch_max(clk, Ordering::AcqRel);
                }
            }
            Err(st) => {
                // SAFETY: release reference.
                unsafe { object::dereference(body) };
                return st;
            }
        }
    }
    // SAFETY: release reference.
    unsafe { object::dereference(body) };
    STATUS_SUCCESS
}

/// `NtRenameTransactionManager` (slot 371): log-file rename requires persistent
/// CLFS log storage.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRenameTransactionManager(
    _log_file_name: *const UNICODE_STRING,
    _existing_tm_guid: *const GUID,
) -> NTSTATUS {
    STATUS_NOT_IMPLEMENTED
}

// ---- Resource Manager syscalls ------------------------------------------

/// `NtCreateResourceManager` (slot 189).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateResourceManager(
    rm_handle: *mut *mut c_void,
    desired_access: u32,
    tm_handle: *mut c_void,
    rm_guid: *const GUID,
    object_attributes: *const OBJECT_ATTRIBUTES,
    create_options: u32,
    description: *const UNICODE_STRING,
) -> NTSTATUS {
    let mode = capture::mode();
    let tm_body = match ref_handle(
        tm_handle,
        &object::TM_TYPE,
        TRANSACTIONMANAGER_CREATE_RM,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let guid = if rm_guid.is_null() {
        new_guid()
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::read(rm_guid, mode) } {
            Ok(g) => g,
            Err(st) => {
                // SAFETY: release TM ref on error.
                unsafe { object::dereference(tm_body) };
                return st;
            }
        }
    };
    let (oa_attrs, explicit_sd) = if object_attributes.is_null() {
        (0, core::ptr::null())
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => (oa.attributes, oa.security_descriptor.cast_const()),
            Ok(None) => (0, core::ptr::null()),
            Err(st) => {
                // SAFETY: release TM ref on error.
                unsafe { object::dereference(tm_body) };
                return st;
            }
        }
    };
    // SAFETY: per caller contract.
    let desc = match unsafe { capture_opt_unicode(description, mode) } {
        Ok(v) => v,
        Err(st) => {
            // SAFETY: release TM ref on error.
            unsafe { object::dereference(tm_body) };
            return st;
        }
    };
    let Some(body) = object::create(&object::RM_TYPE, size_of::<ResourceManager>()) else {
        // SAFETY: release TM ref on error.
        unsafe { object::dereference(tm_body) };
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let tm = tm_body.cast::<TransactionManager>();
    let rm = body.cast::<ResourceManager>();
    // SAFETY: `body` is fresh pool storage; transfer `tm_body` ref into `rm.tm`.
    unsafe {
        rm.write(ResourceManager {
            guid,
            tm,
            create_options,
            description: desc,
            notify_event: core::mem::zeroed::<KEVENT>(),
            state: SpinLock::new(
                Rank::TmResourceManager,
                RmInner {
                    callback: None,
                    rm_key: 0,
                    recovered: false,
                    notifications: VecDeque::new(),
                    recovery_enlistments: Vec::new(),
                },
            ),
        });
        ke::wait::KeInitializeEvent(&raw mut (*rm).notify_event, 0, 0);
        (*tm).state.lock().rms.push(body.addr());
    }
    // SAFETY: `body` is a live KTM object; `explicit_sd` and `rm_handle` satisfy `mode`.
    unsafe {
        finish_ktm_create(
            body,
            &object::RM_TYPE,
            desired_access,
            oa_attrs,
            explicit_sd,
            mode,
            rm_handle,
            || {
                TM_REGISTRY.lock().rms.insert(guid_key(&guid), body.addr());
            },
        )
    }
}

/// `NtOpenResourceManager` (slot 298).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenResourceManager(
    rm_handle: *mut *mut c_void,
    desired_access: u32,
    tm_handle: *mut c_void,
    rm_guid: *const GUID,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    let tm_body = match ref_handle(tm_handle, &object::TM_TYPE, 0, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    if rm_guid.is_null() {
        // SAFETY: release TM handle reference.
        unsafe { object::dereference(tm_body) };
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    // SAFETY: per caller contract.
    let guid = match unsafe { capture::read(rm_guid, mode) } {
        Ok(g) => g,
        Err(st) => {
            // SAFETY: release TM handle reference.
            unsafe { object::dereference(tm_body) };
            return st;
        }
    };
    let oa_attrs = if object_attributes.is_null() {
        0
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => oa.attributes,
            Ok(None) => 0,
            Err(st) => {
                // SAFETY: release TM handle reference.
                unsafe { object::dereference(tm_body) };
                return st;
            }
        }
    };
    let found = {
        let reg = TM_REGISTRY.lock();
        reg.rms.get(&guid_key(&guid)).copied().and_then(|addr| {
            let p = core::ptr::with_exposed_provenance_mut::<u8>(addr);
            // SAFETY: `TM_REGISTRY` keeps `p` alive until unlinked; `rm.tm` is immutable.
            let rm_tm = unsafe { (*p.cast::<ResourceManager>()).tm };
            if rm_tm != tm_body.cast::<TransactionManager>() {
                return None;
            }
            // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
            unsafe { object::try_reference(p) }.then_some(p)
        })
    };
    // SAFETY: release TM handle reference.
    unsafe { object::dereference(tm_body) };
    let Some(body) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    // SAFETY: `body` is a live referenced KTM object; `rm_handle` satisfies `mode`.
    unsafe {
        finish_ktm_open(
            body,
            &object::RM_TYPE,
            desired_access,
            oa_attrs,
            mode,
            rm_handle,
        )
    }
}

/// `NtQueryInformationResourceManager` (slot 332).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationResourceManager(
    rm_handle: *mut c_void,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NTSTATUS {
    const RM_BASIC_INFO: u32 = 0;
    const RM_COMPLETION_INFO: u32 = 1;
    let mode = capture::mode();
    let body = match ref_handle(
        rm_handle,
        &object::RM_TYPE,
        RESOURCEMANAGER_QUERY_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let rm = body.cast::<ResourceManager>();
    let mut payload = Vec::new();
    // SAFETY: `rm` is live.
    let st = unsafe {
        match info_class {
            RM_BASIC_INFO => {
                // `RESOURCEMANAGER_BASIC_INFORMATION`: GUID(16) + DescLen(4) + Desc UTF-16.
                payload.extend_from_slice(&guid_key(&(*rm).guid));
                let blen = ((*rm).description.len() * 2) as u32;
                payload.extend_from_slice(&blen.to_le_bytes());
                for &ch in &(*rm).description {
                    payload.extend_from_slice(&ch.to_le_bytes());
                }
                STATUS_SUCCESS
            }
            RM_COMPLETION_INFO => {
                payload.resize(16, 0);
                STATUS_SUCCESS
            }
            _ => STATUS_INVALID_INFO_CLASS,
        }
    };
    // SAFETY: release handle ref.
    unsafe { object::dereference(body) };
    if !nt_success(st) {
        return st;
    }
    if !return_len.is_null() {
        // SAFETY: per caller contract.
        if let Err(s) = unsafe { capture::write(return_len, payload.len() as u32, mode) } {
            return s;
        }
    }
    if (info_len as usize) < payload.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: per caller contract.
    if let Err(s) = unsafe { capture::copy_to_caller(info_buf, &payload, mode) } {
        return s;
    }
    STATUS_SUCCESS
}

/// `NtSetInformationResourceManager` (slot 409).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationResourceManager(
    rm_handle: *mut c_void,
    info_class: u32,
    _info_buf: *const u8,
    _info_len: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        rm_handle,
        &object::RM_TYPE,
        RESOURCEMANAGER_SET_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    match info_class {
        0 | 1 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtRecoverResourceManager` (slot 362).
///
/// # Safety
/// `rm_handle` is a valid RM handle.
pub unsafe extern "C" fn NtRecoverResourceManager(rm_handle: *mut c_void) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(rm_handle, &object::RM_TYPE, RESOURCEMANAGER_RECOVER, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: `body` is a live `RM_TYPE`.
    let st = unsafe { super::TmRecoverResourceManager(body.cast()) };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    st
}

/// `NtGetNotificationResourceManager` (slot 250).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtGetNotificationResourceManager(
    rm_handle: *mut c_void,
    transaction_notification: *mut u8,
    notification_length: u32,
    timeout: *const i64,
    return_length: *mut u32,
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
    let mode = capture::mode();
    let to = if timeout.is_null() {
        None
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let body = match ref_handle(
        rm_handle,
        &object::RM_TYPE,
        RESOURCEMANAGER_GET_NOTIFICATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let rm = body.cast::<ResourceManager>();
    let abs_deadline_interrupt: Option<u64> = match to {
        None => None,
        Some(0) => Some(0),
        Some(v) if v < 0 => Some(ke::time::interrupt_time().saturating_add(v.unsigned_abs())),
        Some(_) => None,
    };
    let item = loop {
        let popped = {
            // SAFETY: `rm` is live.
            let mut st = unsafe { (*rm).state.lock() };
            st.notifications.pop_front()
        };
        if let Some(n) = popped {
            break Ok(n);
        }
        // SAFETY: `rm.notify_event` is live while `rm` is referenced.
        unsafe { ke::wait::KeResetEvent(&raw mut (*rm).notify_event) };
        // Re-check after reset to avoid lost wakeup.
        if let Some(n) = {
            // SAFETY: `rm` is live.
            unsafe { (*rm).state.lock().notifications.pop_front() }
        } {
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
        // SAFETY: wait on notification event.
        let wst = unsafe {
            ke::wait::wait_as(
                Some((&raw mut (*rm).notify_event).cast()),
                step_to,
                mode,
                false,
            )
        };
        if wst == ke::wait::STATUS_TIMEOUT {
            break Err(STATUS_TIMEOUT);
        }
        if wst != 0 {
            break Err(wst as NTSTATUS);
        }
    };
    let n = match item {
        Ok(n) => n,
        Err(st) => {
            // SAFETY: release handle ref.
            unsafe { object::dereference(body) };
            return st;
        }
    };
    let total = HDR_SIZE + n.argument.len();
    if !return_length.is_null() {
        // SAFETY: per caller contract.
        if let Err(st) = unsafe { capture::write(return_length, total as u32, mode) } {
            // SAFETY: re-queue notification so caller doesn't lose it, then deref.
            unsafe {
                (*rm).state.lock().notifications.push_front(n);
                ke::wait::KeSetEvent(&raw mut (*rm).notify_event, 0, 0);
                object::dereference(body);
            }
            return st;
        }
    }
    if (notification_length as usize) < total {
        // Re-queue at head so the caller can retry with a larger buffer.
        // SAFETY: `rm` is still referenced by `body`.
        unsafe {
            (*rm).state.lock().notifications.push_front(n);
            ke::wait::KeSetEvent(&raw mut (*rm).notify_event, 0, 0);
            object::dereference(body);
        }
        return STATUS_BUFFER_TOO_SMALL;
    }
    // Keep `rm` referenced across serialization and copy-out so an OOM or user
    // copy fault re-queues `n` at the front instead of silently dropping it (TM-1).
    // SAFETY: `body` was referenced by `ref_handle`.
    let rm_ref = unsafe { object::ObRef::adopt(body) };
    let Ok(mut out) = crate::rt::try_vec_with_capacity::<u8>(total) else {
        // SAFETY: `rm_ref` keeps `rm` alive.
        unsafe {
            (*rm).state.lock().notifications.push_front(n);
            ke::wait::KeSetEvent(&raw mut (*rm).notify_event, 0, 0);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    out.extend_from_slice(&(n.transaction_key as u64).to_le_bytes());
    out.extend_from_slice(&n.notification.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&n.virtual_clock.to_le_bytes());
    out.extend_from_slice(&(n.argument.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&n.argument);
    // SAFETY: per caller contract.
    if let Err(st) = unsafe { capture::copy_to_caller(transaction_notification, &out, mode) } {
        // SAFETY: `rm_ref` keeps `rm` alive; re-queue `n` so caller can retry.
        unsafe {
            (*rm).state.lock().notifications.push_front(n);
            ke::wait::KeSetEvent(&raw mut (*rm).notify_event, 0, 0);
        }
        return st;
    }
    drop(rm_ref);
    STATUS_SUCCESS
}

// ---- Transaction syscalls -----------------------------------------------

/// `NtCreateTransaction` (slot 198).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateTransaction(
    tx_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    uow: *const GUID,
    tm_handle: *mut c_void,
    _create_options: u32,
    isolation_level: u32,
    isolation_flags: u32,
    timeout: *const i64,
    description: *const UNICODE_STRING,
) -> NTSTATUS {
    let mode = capture::mode();
    let tm_body = if tm_handle.is_null() {
        core::ptr::null_mut()
    } else {
        match ref_handle(
            tm_handle,
            &object::TM_TYPE,
            TRANSACTIONMANAGER_BIND_TRANSACTION,
            mode,
        ) {
            Ok(b) => {
                // Reject new transactions on a persistent TM until initial
                // log recovery (`NtRecoverTransactionManager`) brings it online.
                // SAFETY: `b` is a live referenced `TransactionManager`.
                if !unsafe { super::is_tm_online(b.cast()) } {
                    // SAFETY: release TM handle reference.
                    unsafe { object::dereference(b) };
                    return STATUS_TRANSACTIONMANAGER_NOT_ONLINE;
                }
                b
            }
            Err(st) => return st,
        }
    };
    let guid = if uow.is_null() {
        new_guid()
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::read(uow, mode) } {
            Ok(g) => g,
            Err(st) => {
                if !tm_body.is_null() {
                    // SAFETY: release TM ref on error.
                    unsafe { object::dereference(tm_body) };
                }
                return st;
            }
        }
    };
    let (oa_attrs, explicit_sd) = if object_attributes.is_null() {
        (0, core::ptr::null())
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => (oa.attributes, oa.security_descriptor.cast_const()),
            Ok(None) => (0, core::ptr::null()),
            Err(st) => {
                if !tm_body.is_null() {
                    // SAFETY: release TM ref.
                    unsafe { object::dereference(tm_body) };
                }
                return st;
            }
        }
    };
    let to_val = if timeout.is_null() {
        0
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => v,
            Err(st) => {
                if !tm_body.is_null() {
                    // SAFETY: release TM ref.
                    unsafe { object::dereference(tm_body) };
                }
                return st;
            }
        }
    };
    // SAFETY: per caller contract.
    let desc = match unsafe { capture_opt_unicode(description, mode) } {
        Ok(v) => v,
        Err(st) => {
            if !tm_body.is_null() {
                // SAFETY: release TM ref.
                unsafe { object::dereference(tm_body) };
            }
            return st;
        }
    };
    let Some(body) = object::create(&object::TX_TYPE, size_of::<Transaction>()) else {
        if !tm_body.is_null() {
            // SAFETY: release TM ref.
            unsafe { object::dereference(tm_body) };
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let tx = body.cast::<Transaction>();
    // SAFETY: fresh pool storage; transfer `tm_body` ref into `tx.tm`.
    unsafe {
        tx.write(Transaction {
            guid,
            tm: tm_body.cast(),
            isolation_level,
            isolation_flags,
            done_event: core::mem::zeroed::<KEVENT>(),
            state: SpinLock::new(
                Rank::TmTransaction,
                TxInner {
                    timeout: to_val,
                    description: desc,
                    machine: TransactionMachine::new(),
                    enlistments: Vec::new(),
                },
            ),
        });
        ke::wait::KeInitializeEvent(&raw mut (*tx).done_event, 0, 0);
    }
    // SAFETY: `body` is a live KTM object; `explicit_sd` and `tx_handle` satisfy `mode`.
    unsafe {
        finish_ktm_create(
            body,
            &object::TX_TYPE,
            desired_access,
            oa_attrs,
            explicit_sd,
            mode,
            tx_handle,
            || {
                TM_REGISTRY.lock().txs.insert(guid_key(&guid), body.addr());
            },
        )
    }
}

/// `NtOpenTransaction` (slot 304).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenTransaction(
    tx_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    uow: *const GUID,
    _tm_handle: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    if uow.is_null() {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    // SAFETY: per caller contract.
    let guid = match unsafe { capture::read(uow, mode) } {
        Ok(g) => g,
        Err(st) => return st,
    };
    let oa_attrs = if object_attributes.is_null() {
        0
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => oa.attributes,
            Ok(None) => 0,
            Err(st) => return st,
        }
    };
    let found = {
        let reg = TM_REGISTRY.lock();
        reg.txs.get(&guid_key(&guid)).copied().and_then(|addr| {
            let p = core::ptr::with_exposed_provenance_mut::<u8>(addr);
            // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
            unsafe { object::try_reference(p) }.then_some(p)
        })
    };
    let Some(body) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    // SAFETY: `body` is a live referenced KTM object; `tx_handle` satisfies `mode`.
    unsafe {
        finish_ktm_open(
            body,
            &object::TX_TYPE,
            desired_access,
            oa_attrs,
            mode,
            tx_handle,
        )
    }
}

/// `NtCommitTransaction` (slot 153).
///
/// # Safety
/// `tx_handle` is a valid transaction handle.
pub unsafe extern "C" fn NtCommitTransaction(tx_handle: *mut c_void, wait: u8) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(tx_handle, &object::TX_TYPE, TRANSACTION_COMMIT, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let freeze_st = wait_until_thawed(mode);
    if freeze_st != STATUS_SUCCESS {
        // SAFETY: release handle ref.
        unsafe { object::dereference(body) };
        return freeze_st;
    }
    let tx = body.cast::<Transaction>();
    // SAFETY: `tx` is live and referenced.
    let res = unsafe { (*tx).state.lock().machine.begin_commit() };
    let status = match res {
        Ok(actions) => {
            // SAFETY: `tx` is live and referenced.
            let dst = unsafe { dispatch_actions(tx, actions) };
            if !nt_success(dst) {
                dst
            } else if wait != 0 {
                // SAFETY: wait until 2PC completes (interruptible for `UserMode`).
                let wst = unsafe {
                    ke::wait::wait_as(Some((&raw mut (*tx).done_event).cast()), None, mode, false)
                };
                if wst != 0 {
                    wst as NTSTATUS
                } else {
                    // SAFETY: `tx` is live.
                    let outcome = unsafe { (*tx).state.lock().machine.outcome() };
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
    };
    // SAFETY: release handle ref.
    unsafe { object::dereference(body) };
    status
}

/// `NtRollbackTransaction` (slot 384).
///
/// # Safety
/// `tx_handle` is a valid transaction handle.
pub unsafe extern "C" fn NtRollbackTransaction(tx_handle: *mut c_void, wait: u8) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(tx_handle, &object::TX_TYPE, TRANSACTION_ROLLBACK, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let tx = body.cast::<Transaction>();
    // SAFETY: `tx` is live.
    let res = unsafe { (*tx).state.lock().machine.begin_rollback() };
    let status = match res {
        Ok(actions) => {
            // SAFETY: `tx` is live.
            let dst = unsafe { dispatch_actions(tx, actions) };
            if !nt_success(dst) {
                dst
            } else if wait != 0 {
                // SAFETY: wait until rollback finishes (interruptible for `UserMode`).
                let wst = unsafe {
                    ke::wait::wait_as(Some((&raw mut (*tx).done_event).cast()), None, mode, false)
                };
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
    };
    // SAFETY: release handle ref.
    unsafe { object::dereference(body) };
    status
}

/// `NtCreateRegistryTransaction` (slot 188): create a lightweight registry
/// transaction backed by a KTM `Transaction` object (`NetSetupSvc.dll`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateRegistryTransaction(
    tx_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    create_options: u32,
) -> NTSTATUS {
    let eff_access = if desired_access == 0 {
        TRANSACTION_COMMIT | TRANSACTION_ROLLBACK | TRANSACTION_QUERY_INFORMATION
    } else {
        desired_access
    };
    // SAFETY: delegates to `NtCreateTransaction` with null TM/UOW/timeout/description.
    unsafe {
        NtCreateTransaction(
            tx_handle,
            eff_access,
            object_attributes,
            core::ptr::null(),
            core::ptr::null_mut(),
            create_options,
            0,
            0,
            core::ptr::null(),
            core::ptr::null(),
        )
    }
}

/// `NtOpenRegistryTransaction` (slot 297): open a named lightweight registry
/// transaction.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenRegistryTransaction(
    tx_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    // SAFETY: delegates to `NtOpenTransaction` with null UOW/TM.
    unsafe {
        NtOpenTransaction(
            tx_handle,
            desired_access,
            object_attributes,
            core::ptr::null(),
            core::ptr::null_mut(),
        )
    }
}

/// `NtCommitRegistryTransaction` (slot 152): commit a lightweight registry
/// transaction synchronously.
///
/// # Safety
/// Handle must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCommitRegistryTransaction(
    tx_handle: *mut c_void,
    _flags: u32,
) -> NTSTATUS {
    // SAFETY: delegates to synchronous `NtCommitTransaction`.
    unsafe { NtCommitTransaction(tx_handle, 1) }
}

/// `NtRollbackRegistryTransaction` (slot 383): roll back a lightweight
/// registry transaction synchronously.
///
/// # Safety
/// Handle must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRollbackRegistryTransaction(
    tx_handle: *mut c_void,
    _flags: u32,
) -> NTSTATUS {
    // SAFETY: delegates to synchronous `NtRollbackTransaction`.
    unsafe { NtRollbackTransaction(tx_handle, 1) }
}

/// `NtQueryInformationTransaction` (slot 333).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationTransaction(
    tx_handle: *mut c_void,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NTSTATUS {
    const TX_BASIC_INFO: u32 = 0;
    const TX_PROPERTIES_INFO: u32 = 1;
    let mode = capture::mode();
    let body = match ref_handle(
        tx_handle,
        &object::TX_TYPE,
        TRANSACTION_QUERY_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let tx = body.cast::<Transaction>();
    let mut payload = Vec::new();
    // SAFETY: `tx` is live.
    let st = unsafe {
        let s = (*tx).state.lock();
        let state_val = s.machine.tx_state() as u32;
        let outcome_val = s.machine.outcome() as u32;
        match info_class {
            TX_BASIC_INFO => {
                // `TRANSACTION_BASIC_INFORMATION`: GUID(16) + State(4) + Outcome(4) = 24 bytes.
                payload.extend_from_slice(&guid_key(&(*tx).guid));
                payload.extend_from_slice(&state_val.to_le_bytes());
                payload.extend_from_slice(&outcome_val.to_le_bytes());
                STATUS_SUCCESS
            }
            TX_PROPERTIES_INFO => {
                // `TRANSACTION_PROPERTIES_INFORMATION`:
                // IsolationLevel(4) + IsolationFlags(4) + Timeout(8) + Outcome(4) + DescLen(4) + Desc.
                payload.extend_from_slice(&(*tx).isolation_level.to_le_bytes());
                payload.extend_from_slice(&(*tx).isolation_flags.to_le_bytes());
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
    // SAFETY: release handle ref.
    unsafe { object::dereference(body) };
    if !nt_success(st) {
        return st;
    }
    if !return_len.is_null() {
        // SAFETY: per caller contract.
        if let Err(s) = unsafe { capture::write(return_len, payload.len() as u32, mode) } {
            return s;
        }
    }
    if (info_len as usize) < payload.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: per caller contract.
    if let Err(s) = unsafe { capture::copy_to_caller(info_buf, &payload, mode) } {
        return s;
    }
    STATUS_SUCCESS
}

/// `NtSetInformationTransaction` (slot 412).
///
/// Implements `TransactionPropertiesInformation` (updating timeout and
/// description); returns `STATUS_INVALID_INFO_CLASS` or `STATUS_NOT_IMPLEMENTED`
/// for unsupported classes.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationTransaction(
    tx_handle: *mut c_void,
    info_class: u32,
    info_buf: *const u8,
    info_len: u32,
) -> NTSTATUS {
    const TX_PROPERTIES_INFO: u32 = 1;
    const TX_PROPS_HEADER: usize = 24;
    let mode = capture::mode();
    let body = match ref_handle(
        tx_handle,
        &object::TX_TYPE,
        TRANSACTION_SET_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let st = match info_class {
        TX_PROPERTIES_INFO => {
            if info_buf.is_null() || (info_len as usize) < TX_PROPS_HEADER || info_len > 64 * 1024 {
                STATUS_INVALID_PARAMETER
            } else {
                // SAFETY: per caller contract.
                match unsafe { capture::capture_bytes(info_buf, info_len as usize, mode) } {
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
                            let tx = body.cast::<Transaction>();
                            // SAFETY: `tx` is live.
                            unsafe {
                                let mut s = (*tx).state.lock();
                                s.timeout = new_timeout;
                                s.description = new_desc;
                            }
                            STATUS_SUCCESS
                        }
                    }
                    Err(s) => s,
                }
            }
        }
        0 | 2..=4 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    st
}

/// `NtEnumerateTransactionObject` (slot 225).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtEnumerateTransactionObject(
    root_object_handle: *mut c_void,
    query_type: u32,
    object_cursor: *mut u8,
    cursor_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    // `KTMOBJECT_CURSOR`: LastQuery GUID(16) + ObjectIdCount(4) + ObjectIds[N].
    const SE_BACKUP_PRIVILEGE: nk_ntabi::se::LUID = nk_ntabi::se::LUID {
        LowPart: 17,
        HighPart: 0,
    };
    let mode = capture::mode();
    let guids: Vec<[u8; 16]> = match query_type {
        0 => {
            // Enumerate transactions (optionally scoped to a TM handle).
            let tm_filter = if !root_object_handle.is_null() {
                match ref_handle(
                    root_object_handle,
                    &object::TM_TYPE,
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
            let list = {
                let reg = TM_REGISTRY.lock();
                reg.txs
                    .iter()
                    .filter(|&(_, &addr)| match tm_filter {
                        Some(tm_body) => {
                            let p = core::ptr::with_exposed_provenance::<Transaction>(addr);
                            // SAFETY: `TM_REGISTRY` keeps `p` alive; `tm` is immutable.
                            unsafe { (*p).tm == tm_body.cast::<TransactionManager>() }
                        }
                        None => true,
                    })
                    .map(|(k, _)| *k)
                    .collect()
            };
            if let Some(tm_body) = tm_filter {
                // SAFETY: release handle reference.
                unsafe { object::dereference(tm_body) };
            }
            list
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
            TM_REGISTRY.lock().tms.keys().copied().collect()
        }
        2 => {
            // Enumerate resource managers scoped to a TM handle.
            let tm_body = match ref_handle(
                root_object_handle,
                &object::TM_TYPE,
                TRANSACTIONMANAGER_QUERY_INFORMATION,
                mode,
            ) {
                Ok(b) => b,
                Err(st) => return st,
            };
            let list = {
                let reg = TM_REGISTRY.lock();
                reg.rms
                    .iter()
                    .filter(|&(_, &addr)| {
                        let p = core::ptr::with_exposed_provenance::<ResourceManager>(addr);
                        // SAFETY: `TM_REGISTRY` keeps `p` alive; `tm` is immutable.
                        unsafe { (*p).tm == tm_body.cast::<TransactionManager>() }
                    })
                    .map(|(k, _)| *k)
                    .collect()
            };
            // SAFETY: release handle reference.
            unsafe { object::dereference(tm_body) };
            list
        }
        3 => {
            // Enumerate enlistments scoped to an RM handle.
            let rm_body = match ref_handle(
                root_object_handle,
                &object::RM_TYPE,
                RESOURCEMANAGER_QUERY_INFORMATION,
                mode,
            ) {
                Ok(b) => b,
                Err(st) => return st,
            };
            let list = {
                let reg = TM_REGISTRY.lock();
                reg.ens
                    .iter()
                    .filter(|&(_, &addr)| {
                        let p = core::ptr::with_exposed_provenance::<Enlistment>(addr);
                        // SAFETY: `TM_REGISTRY` keeps `p` alive; `rm` is immutable.
                        unsafe { (*p).rm == rm_body.cast::<ResourceManager>() }
                    })
                    .map(|(k, _)| *k)
                    .collect()
            };
            // SAFETY: release handle reference.
            unsafe { object::dereference(rm_body) };
            list
        }
        _ => return STATUS_INVALID_PARAMETER,
    };
    let needed = 20 + guids.len() * 16;
    if !return_length.is_null() {
        // SAFETY: per caller contract.
        if let Err(st) = unsafe { capture::write(return_length, needed as u32, mode) } {
            return st;
        }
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
    // SAFETY: per caller contract.
    if let Err(st) = unsafe { capture::copy_to_caller(object_cursor, &out, mode) } {
        return st;
    }
    if emit == 0 {
        STATUS_NO_MORE_ENTRIES
    } else {
        STATUS_SUCCESS
    }
}

/// `NtFreezeTransactions` (slot 239).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtFreezeTransactions(
    _freeze_timeout: *const i64,
    thaw_timeout: *const i64,
) -> NTSTATUS {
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
    let thaw_opt = if thaw_timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(thaw_timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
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
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateEnlistment(
    en_handle: *mut *mut c_void,
    desired_access: u32,
    rm_handle: *mut c_void,
    tx_handle: *mut c_void,
    object_attributes: *const OBJECT_ATTRIBUTES,
    create_options: u32,
    notification_mask: u32,
    enlistment_key: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let rm_body = match ref_handle(rm_handle, &object::RM_TYPE, RESOURCEMANAGER_ENLIST, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let tx_body = match ref_handle(tx_handle, &object::TX_TYPE, TRANSACTION_ENLIST, mode) {
        Ok(b) => b,
        Err(st) => {
            // SAFETY: release RM ref.
            unsafe { object::dereference(rm_body) };
            return st;
        }
    };
    let (oa_attrs, explicit_sd) = if object_attributes.is_null() {
        (0, core::ptr::null_mut())
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => (oa.attributes, oa.security_descriptor),
            Ok(None) => (0, core::ptr::null_mut()),
            Err(st) => {
                // SAFETY: release refs.
                unsafe {
                    object::dereference(tx_body);
                    object::dereference(rm_body);
                }
                return st;
            }
        }
    };
    let mut local_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: if mode == nk_ntabi::io::KERNEL_MODE {
            oa_attrs
        } else {
            oa_attrs & !nk_ntabi::ob::OBJ_KERNEL_HANDLE
        },
        SecurityDescriptor: explicit_sd,
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut k_handle = core::ptr::null_mut();
    // SAFETY: `rm_body` and `tx_body` are referenced live objects.
    let st = unsafe {
        super::TmCreateEnlistment(
            &raw mut k_handle,
            mode,
            desired_access,
            &raw mut local_oa,
            rm_body.cast(),
            tx_body.cast(),
            create_options,
            notification_mask,
            enlistment_key,
        )
    };
    // SAFETY: drop our temporary refs (`TmCreateEnlistment` took its own).
    unsafe {
        object::dereference(tx_body);
        object::dereference(rm_body);
    }
    if !nt_success(st) {
        return st;
    }
    // SAFETY: per caller contract.
    if let Err(wst) = unsafe { capture::write(en_handle, k_handle, mode) } {
        let _ = handle::close_for(k_handle as u64, capture::handle_mode(mode));
        return wst;
    }
    STATUS_SUCCESS
}

/// `NtOpenEnlistment` (slot 284).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenEnlistment(
    en_handle: *mut *mut c_void,
    desired_access: u32,
    rm_handle: *mut c_void,
    en_guid: *const GUID,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    let rm_body = match ref_handle(rm_handle, &object::RM_TYPE, 0, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    if en_guid.is_null() {
        // SAFETY: release RM handle reference.
        unsafe { object::dereference(rm_body) };
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    // SAFETY: per caller contract.
    let guid = match unsafe { capture::read(en_guid, mode) } {
        Ok(g) => g,
        Err(st) => {
            // SAFETY: release RM handle reference.
            unsafe { object::dereference(rm_body) };
            return st;
        }
    };
    let oa_attrs = if object_attributes.is_null() {
        0
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => oa.attributes,
            Ok(None) => 0,
            Err(st) => {
                // SAFETY: release RM handle reference.
                unsafe { object::dereference(rm_body) };
                return st;
            }
        }
    };
    let found = {
        let reg = TM_REGISTRY.lock();
        reg.ens.get(&guid_key(&guid)).copied().and_then(|addr| {
            let p = core::ptr::with_exposed_provenance_mut::<u8>(addr);
            // SAFETY: `TM_REGISTRY` keeps `p` alive until unlinked; `en.rm` is immutable.
            let en_rm = unsafe { (*p.cast::<Enlistment>()).rm };
            if en_rm != rm_body.cast::<ResourceManager>() {
                return None;
            }
            // SAFETY: `TM_REGISTRY` keeps `p` from being freed before unlinking.
            unsafe { object::try_reference(p) }.then_some(p)
        })
    };
    // SAFETY: release RM handle reference.
    unsafe { object::dereference(rm_body) };
    let Some(body) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    // SAFETY: `body` is a live referenced KTM object; `en_handle` satisfies `mode`.
    unsafe {
        finish_ktm_open(
            body,
            &object::EN_TYPE,
            desired_access,
            oa_attrs,
            mode,
            en_handle,
        )
    }
}

/// `NtQueryInformationEnlistment` (slot 329).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationEnlistment(
    en_handle: *mut c_void,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NTSTATUS {
    const EN_BASIC_INFO: u32 = 0;
    const EN_RECOVERY_INFO: u32 = 1;
    let mode = capture::mode();
    let body = match ref_handle(
        en_handle,
        &object::EN_TYPE,
        ENLISTMENT_QUERY_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let en = body.cast::<Enlistment>();
    let mut payload = Vec::new();
    // SAFETY: `en`, `en.tx`, and `en.rm` are live.
    let st = unsafe {
        match info_class {
            EN_BASIC_INFO => {
                // `ENLISTMENT_BASIC_INFORMATION`: EnlistmentId(16) + TransactionId(16) + RmId(16) = 48B.
                payload.extend_from_slice(&guid_key(&(*en).guid));
                payload.extend_from_slice(&guid_key(&(*en).tx_guid));
                payload.extend_from_slice(&guid_key(&(*(*en).rm).guid));
                STATUS_SUCCESS
            }
            EN_RECOVERY_INFO => {
                let rec = (*en).recovery_info.lock();
                payload.extend_from_slice(&rec);
                STATUS_SUCCESS
            }
            _ => STATUS_INVALID_INFO_CLASS,
        }
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    if !nt_success(st) {
        return st;
    }
    if !return_len.is_null() {
        // SAFETY: per caller contract.
        if let Err(s) = unsafe { capture::write(return_len, payload.len() as u32, mode) } {
            return s;
        }
    }
    if (info_len as usize) < payload.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: per caller contract.
    if let Err(s) = unsafe { capture::copy_to_caller(info_buf, &payload, mode) } {
        return s;
    }
    STATUS_SUCCESS
}

/// `NtSetInformationEnlistment` (slot 406).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationEnlistment(
    en_handle: *mut c_void,
    info_class: u32,
    info_buf: *const u8,
    info_len: u32,
) -> NTSTATUS {
    const EN_RECOVERY_INFO: u32 = 1;
    let mode = capture::mode();
    let body = match ref_handle(
        en_handle,
        &object::EN_TYPE,
        ENLISTMENT_SET_INFORMATION,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let st = match info_class {
        EN_RECOVERY_INFO => {
            if info_buf.is_null() || info_len > 64 * 1024 {
                STATUS_INVALID_PARAMETER
            } else {
                // SAFETY: per caller contract.
                match unsafe { capture::capture_bytes(info_buf, info_len as usize, mode) } {
                    Ok(bytes) => {
                        let en = body.cast::<Enlistment>();
                        // SAFETY: `en` is live.
                        let pst = unsafe {
                            if !(*en).tx.is_null() && (*en).persisted.load(Ordering::Acquire) {
                                super::persist_record(
                                    (*(*en).tx).tm,
                                    &nk_tm::log::Record::RecoveryInfo {
                                        en_guid: guid_key(&(*en).guid),
                                        recovery_info: bytes.clone(),
                                    },
                                )
                            } else {
                                Ok(())
                            }
                        };
                        match pst {
                            Ok(()) => {
                                // SAFETY: `en` is live.
                                unsafe { *(*en).recovery_info.lock() = bytes };
                                STATUS_SUCCESS
                            }
                            Err(s) => s,
                        }
                    }
                    Err(s) => s,
                }
            }
        }
        0 => STATUS_NOT_IMPLEMENTED,
        _ => STATUS_INVALID_INFO_CLASS,
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    st
}

/// Shared helper for `Nt{PrePrepare,Prepare,Commit,Rollback}Complete`,
/// `NtRollbackEnlistment`, `NtReadOnlyEnlistment`, `NtSinglePhaseReject`,
/// and superior-TM `Nt{PrePrepare,Prepare,Commit}Enlistment`.
///
/// # Safety
/// `tm_virtual_clock` is null or readable under `PreviousMode`.
unsafe fn enlistment_handle_op(
    en_handle: *mut c_void,
    tm_virtual_clock: *const i64,
    desired_access: u32,
    op: unsafe extern "C" fn(*mut c_void, *const i64) -> NTSTATUS,
) -> NTSTATUS {
    let mode = capture::mode();
    let clk_opt = if tm_virtual_clock.is_null() {
        None
    } else {
        // SAFETY: per caller contract.
        match unsafe { capture::read(tm_virtual_clock, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let body = match ref_handle(en_handle, &object::EN_TYPE, desired_access, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    let clk_ptr = clk_opt
        .as_ref()
        .map_or(core::ptr::null(), core::ptr::from_ref);
    // SAFETY: `body` is a live `EN_TYPE`.
    let st = unsafe { op(body.cast(), clk_ptr) };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    st
}

/// `NtPrePrepareComplete` (slot 307).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtPrePrepareComplete(
    en_handle: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        enlistment_handle_op(
            en_handle,
            tm_virtual_clock,
            ENLISTMENT_SUBORDINATE_RIGHTS,
            super::TmPrePrepareComplete,
        )
    }
}

/// `NtPrepareComplete` (slot 309).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtPrepareComplete(
    en_handle: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        enlistment_handle_op(
            en_handle,
            tm_virtual_clock,
            ENLISTMENT_SUBORDINATE_RIGHTS,
            super::TmPrepareComplete,
        )
    }
}

/// `NtCommitComplete` (slot 150).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCommitComplete(
    en_handle: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        enlistment_handle_op(
            en_handle,
            tm_virtual_clock,
            ENLISTMENT_SUBORDINATE_RIGHTS,
            super::TmCommitComplete,
        )
    }
}

/// `NtRollbackComplete` (slot 381).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRollbackComplete(
    en_handle: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        enlistment_handle_op(
            en_handle,
            tm_virtual_clock,
            ENLISTMENT_SUBORDINATE_RIGHTS,
            super::TmRollbackComplete,
        )
    }
}

/// `NtRollbackEnlistment` (slot 382).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRollbackEnlistment(
    en_handle: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        enlistment_handle_op(
            en_handle,
            tm_virtual_clock,
            ENLISTMENT_SUBORDINATE_RIGHTS,
            super::TmRollbackEnlistment,
        )
    }
}

/// `NtReadOnlyEnlistment` (slot 360).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReadOnlyEnlistment(
    en_handle: *mut c_void,
    tm_virtual_clock: *const i64,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        enlistment_handle_op(
            en_handle,
            tm_virtual_clock,
            ENLISTMENT_SUBORDINATE_RIGHTS,
            super::TmReadOnlyEnlistment,
        )
    }
}

/// `NtSinglePhaseReject` (slot 439): single-phase commit optimization is not
/// implemented; validate handle and rights and report `STATUS_NOT_IMPLEMENTED`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSinglePhaseReject(
    en_handle: *mut c_void,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        en_handle,
        &object::EN_TYPE,
        ENLISTMENT_SUBORDINATE_RIGHTS,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    STATUS_NOT_IMPLEMENTED
}

/// `NtRecoverEnlistment` (slot 361).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRecoverEnlistment(
    en_handle: *mut c_void,
    _enlistment_key: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(en_handle, &object::EN_TYPE, ENLISTMENT_RECOVER, mode) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: `body` is live.
    let st = unsafe { super::TmRequestOutcomeEnlistment(body.cast(), core::ptr::null()) };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    st
}

/// `NtPrePrepareEnlistment` (slot 308): superior-TM pre-prepare initiation is
/// not implemented; validate handle and superior rights honestly.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtPrePrepareEnlistment(
    en_handle: *mut c_void,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        en_handle,
        &object::EN_TYPE,
        ENLISTMENT_SUPERIOR_RIGHTS,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    STATUS_NOT_IMPLEMENTED
}

/// `NtPrepareEnlistment` (slot 310): superior-TM prepare initiation is not
/// implemented; validate handle and superior rights honestly.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtPrepareEnlistment(
    en_handle: *mut c_void,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        en_handle,
        &object::EN_TYPE,
        ENLISTMENT_SUPERIOR_RIGHTS,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    STATUS_NOT_IMPLEMENTED
}

/// `NtCommitEnlistment` (slot 151): superior-TM commit initiation is not
/// implemented; validate handle and superior rights honestly.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCommitEnlistment(
    en_handle: *mut c_void,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let body = match ref_handle(
        en_handle,
        &object::EN_TYPE,
        ENLISTMENT_SUPERIOR_RIGHTS,
        mode,
    ) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: release ref.
    unsafe { object::dereference(body) };
    STATUS_NOT_IMPLEMENTED
}
