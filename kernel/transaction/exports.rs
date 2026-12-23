//! WDK driver DDI exports for KTM transactions (`Tm*`).

#![allow(non_snake_case)]

use super::{
    Enlistment, EnlistmentKey, EnlistmentOp, ResourceManager, TmRmNotification, Transaction,
    create_enlistment_inner,
};
use crate::kcore;
use crate::object::{handle, object};
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::etw::GUID;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// [`TmCreateEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcreateenlistment):
/// enlist `resource_manager` in `transaction` with `notification_mask` and
/// `enlistment_key`, returning a handle in `enlistment_handle`.
///
/// # Safety
/// `enlistment_handle` is writable; `resource_manager` and `transaction` are
/// live `RM_TYPE` and `TX_TYPE` objects.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn TmCreateEnlistment(
    enlistment_handle: *mut *mut c_void,
    access_mode: i8,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    resource_manager: *mut ResourceManager,
    transaction: *mut Transaction,
    create_options: u32,
    notification_mask: u32,
    enlistment_key: *mut c_void,
) -> NTSTATUS {
    if enlistment_handle.is_null() || resource_manager.is_null() || transaction.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (attrs, explicit_sd) = if object_attributes.is_null() {
        (nk_ntabi::ob::OBJ_KERNEL_HANDLE, core::ptr::null())
    } else {
        // SAFETY: `object_attributes` is a readable kernel `OBJECT_ATTRIBUTES` per caller contract.
        let oa = unsafe { object_attributes.read_unaligned() };
        (oa.Attributes, oa.SecurityDescriptor.cast_const())
    };
    let mode = crate::syscall::capture::PreviousMode::from_raw(access_mode);
    // SAFETY: `explicit_sd` obeys `mode`.
    let created_sd = match unsafe {
        crate::security::assign_created_sd_with_parent(
            None,
            explicit_sd,
            false,
            object::EN_TYPE.generic_mapping(),
            mode,
        )
    } {
        Ok(sd) => sd,
        Err(st) => return st.as_raw(),
    };
    // SAFETY: `resource_manager` is a live `RM_TYPE` object per caller contract.
    let rm_ref = unsafe { object::ObRef::new_typed(resource_manager) };
    // SAFETY: `transaction` is a live `TX_TYPE` object per caller contract.
    let tx_ref = unsafe { object::ObRef::new_typed(transaction) };
    // SAFETY: `mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(mode) };
    let res = kcore::seh::drop_on_unwind((rm_ref, tx_ref), |(rm_ref, tx_ref)| {
        create_enlistment_inner(
            rm_ref,
            tx_ref,
            &rq,
            desired_access,
            attrs,
            created_sd,
            create_options,
            notification_mask,
            EnlistmentKey(enlistment_key),
        )
        .and_then(handle::PendingHandle::publish)
    });
    match res {
        Ok(h) => {
            // SAFETY: `enlistment_handle` is writable per caller contract.
            unsafe { enlistment_handle.write_unaligned(h.as_raw()) };
            STATUS_SUCCESS
        }
        Err(st) => st.as_raw(),
    }
}

/// [`TmEnableCallbacks`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmenablecallbacks):
/// register an RM notification callback on `resource_manager`.
///
/// # Safety
/// `resource_manager` is a live `RM_TYPE` object.
pub(crate) unsafe extern "C" fn TmEnableCallbacks(
    resource_manager: *mut ResourceManager,
    callback_routine: Option<TmRmNotification>,
    rm_key: *mut c_void,
) -> NTSTATUS {
    if resource_manager.is_null() || callback_routine.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `resource_manager` is a live `RM_TYPE` object per caller contract.
    let rm = unsafe { &*resource_manager };
    let mut st = rm.state.lock();
    st.callback = kcore::seh::DriverFn::new(callback_routine);
    st.rm_key = rm_key.addr();
    STATUS_SUCCESS
}

macro_rules! tm_complete_export {
    ($doc:literal, $name:ident, $op:expr) => {
        #[doc = $doc]
        ///
        /// # Safety
        /// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
        pub(crate) unsafe extern "C" fn $name(
            enlistment: *mut Enlistment,
            tm_virtual_clock: *const i64,
        ) -> NTSTATUS {
            if enlistment.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let clk = if tm_virtual_clock.is_null() {
                None
            } else {
                // SAFETY: `tm_virtual_clock` is readable per caller contract.
                Some(unsafe { tm_virtual_clock.read_unaligned() })
            };
            // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
            let en = unsafe { object::ObRef::new_typed(enlistment) };
            kcore::seh::drop_on_unwind(en, |en| en.complete($op, clk))
        }
    };
}

tm_complete_export!(
    "[`TmPrePrepareComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmprepreparecomplete).",
    TmPrePrepareComplete,
    EnlistmentOp::PrePrepare
);
tm_complete_export!(
    "[`TmPrepareComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmpreparecomplete).",
    TmPrepareComplete,
    EnlistmentOp::Prepare
);
tm_complete_export!(
    "[`TmCommitComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcommitcomplete).",
    TmCommitComplete,
    EnlistmentOp::Commit
);
tm_complete_export!(
    "[`TmRollbackComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackcomplete).",
    TmRollbackComplete,
    EnlistmentOp::Rollback
);
tm_complete_export!(
    "[`TmRollbackEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrollbackenlistment).",
    TmRollbackEnlistment,
    EnlistmentOp::RollbackEnlistment
);
tm_complete_export!(
    "[`TmReadOnlyEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreadonlyenlistment).",
    TmReadOnlyEnlistment,
    EnlistmentOp::ReadOnly
);

/// [`TmRecoverResourceManager`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrecoverresourcemanager):
/// complete RM recovery and deliver `TRANSACTION_NOTIFY_LAST_RECOVER`.
///
/// # Safety
/// `resource_manager` is a live `RM_TYPE` object.
pub(crate) unsafe extern "C" fn TmRecoverResourceManager(
    resource_manager: *mut ResourceManager,
) -> NTSTATUS {
    if resource_manager.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `resource_manager` is a live `RM_TYPE` object per caller contract.
    let rm_ref = unsafe { object::ObRef::new_typed(resource_manager) };
    ResourceManager::recover(rm_ref)
}

/// [`TmReferenceEnlistmentKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmreferenceenlistmentkey).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `key` is writable.
pub(crate) unsafe extern "C" fn TmReferenceEnlistmentKey(
    enlistment: *mut Enlistment,
    key: *mut *mut c_void,
) -> NTSTATUS {
    if enlistment.is_null() || key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
    let en = unsafe { &*enlistment };
    en.key_refs.fetch_add(1, Ordering::AcqRel);
    let k = en.enlistment_key.load(Ordering::Acquire);
    // SAFETY: `key` is writable per caller contract.
    unsafe { key.write_unaligned(k) };
    STATUS_SUCCESS
}

/// [`TmDereferenceEnlistmentKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmdereferenceenlistmentkey).
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `last_reference` is null or writable.
pub(crate) unsafe extern "C" fn TmDereferenceEnlistmentKey(
    enlistment: *mut Enlistment,
    last_reference: *mut u8,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
    let en = unsafe { &*enlistment };
    let prev = en
        .key_refs
        .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            Some(c.saturating_sub(1))
        })
        .unwrap_or(0);
    if !last_reference.is_null() {
        // SAFETY: `last_reference` is writable per caller contract.
        unsafe { last_reference.write_unaligned(u8::from(prev <= 1)) };
    }
    STATUS_SUCCESS
}

/// [`TmRequestOutcomeEnlistment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmrequestoutcomeenlistment):
/// deliver the transaction's known outcome (`COMMIT` or `ROLLBACK`) to `enlistment`.
///
/// # Safety
/// `enlistment` is a live `EN_TYPE` object; `tm_virtual_clock` is null or readable.
pub(crate) unsafe extern "C" fn TmRequestOutcomeEnlistment(
    enlistment: *mut Enlistment,
    _tm_virtual_clock: *const i64,
) -> NTSTATUS {
    if enlistment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `enlistment` is a live `EN_TYPE` object per caller contract.
    let en = unsafe { object::ObRef::new_typed(enlistment) };
    kcore::seh::drop_on_unwind(en, |en| en.request_outcome())
}

/// [`TmGetTransactionId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmgettransactionid).
///
/// # Safety
/// `transaction` is a live `TX_TYPE` object; `transaction_id` is writable.
pub(crate) unsafe extern "C" fn TmGetTransactionId(
    transaction: *mut Transaction,
    transaction_id: *mut GUID,
) {
    if transaction.is_null() || transaction_id.is_null() {
        return;
    }
    // SAFETY: `transaction` is a live `TX_TYPE` object per caller contract.
    let tx = unsafe { &*transaction };
    // SAFETY: `transaction_id` is writable per caller contract.
    unsafe { transaction_id.write_unaligned(tx.guid) };
}

/// [`TmIsTransactionActive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmistransactionactive).
///
/// # Safety
/// `transaction` is a live `TX_TYPE` object.
pub(crate) unsafe extern "C" fn TmIsTransactionActive(transaction: *mut Transaction) -> u8 {
    if transaction.is_null() {
        return 0;
    }
    // SAFETY: `transaction` is a live `TX_TYPE` object per caller contract.
    let tx = unsafe { &*transaction };
    u8::from(tx.state.lock().machine.is_active())
}

/// [`TmIsKTMCommitCoordinator`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmisktmcommitcoordinator):
/// NK's KTM is always the commit coordinator for local transactions.
pub(crate) extern "C" fn TmIsKTMCommitCoordinator(transaction: *mut Transaction) -> u8 {
    u8::from(!transaction.is_null())
}

/// [`TmCurrentTransaction`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-tmcurrenttransaction):
/// return the current thread's active transaction object, or null if none.
pub(crate) extern "C" fn TmCurrentTransaction() -> *mut Transaction {
    core::ptr::null_mut()
}
