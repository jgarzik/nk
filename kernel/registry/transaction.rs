//! Registry transactions (`REGISTRY_TRANSACTION_TYPE`): the lightweight kind,
//! without a transaction manager, that `NtCreateRegistryTransaction` makes.
//! A handle to one, or to one of the kernel transaction manager's, is what a
//! transacted key service takes.

use crate::kcore::SpinLock;
use crate::kcore::spinlock::Rank;
use crate::object::handle::PendingHandle;
use crate::object::object::{self, ObRef};
use crate::object::{handle, named};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

/// Body of a `REGISTRY_TRANSACTION_TYPE` object.
pub(crate) struct RegistryTransaction {
    /// Until it is committed or rolled back, once and for all.
    active: SpinLock<bool>,
}

// SAFETY: a `REGISTRY_TRANSACTION_TYPE` body is a `RegistryTransaction` before
// it is published.
unsafe impl object::TypedBody for RegistryTransaction {
    const TYPE: &'static object::ObjectType = &object::REGISTRY_TRANSACTION_TYPE;
}

// SAFETY: a `RegistryTransaction` is NK's own, and all of it is behind its
// lock.
unsafe impl object::SafeBody for RegistryTransaction {}

crate::define_right!(RegistryTransaction =>
    struct Enlist = 0x0004;
    struct Commit = 0x0008;
    struct Rollback = 0x0010;
);

impl RegistryTransaction {
    fn make(name: Option<&[u16]>) -> Option<ObRef<Self>> {
        let body = object::InitValue(Self {
            active: SpinLock::new(Rank::TableLeaf, true),
        });
        match name {
            Some(name) => object::create_named_in_place(name, body),
            None => object::create_in_place(body),
        }
    }

    /// End it, unless it has ended.
    fn end(&self) -> NtResult {
        if core::mem::replace(&mut *self.active.lock(), false) {
            Ok(NtSuccess::SUCCESS)
        } else {
            Err(nk_ntabi::nt_err!(STATUS_TRANSACTION_NOT_ACTIVE))
        }
    }
}

/// Register `REGISTRY_TRANSACTION_TYPE` with the object manager.
pub(super) fn register_object_type() {
    object::Kind::<RegistryTransaction>::new().register_plain();
}

/// `NtCreateRegistryTransaction`. One that was there is no news to the
/// caller, unlike every other type's.
pub(super) fn create(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    create_options: u32,
    publish: impl FnOnce(PendingHandle) -> Result<(), NtError>,
) -> NtResult {
    if create_options != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    named::create(rq, desired_access, oa, RegistryTransaction::make, publish)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtOpenRegistryTransaction`.
pub(super) fn open(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
) -> Result<PendingHandle, NtError> {
    named::open::<RegistryTransaction>(rq, desired_access, oa)
}

/// `NtCommitRegistryTransaction`.
pub(super) fn commit(rq: &Requestor<'_>, transaction: Handle, flags: u32) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    handle::lookup::<RegistryTransaction, Commit>(transaction, rq)?.end()
}

/// `NtRollbackRegistryTransaction`.
pub(super) fn rollback(rq: &Requestor<'_>, transaction: Handle, flags: u32) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    handle::lookup::<RegistryTransaction, Rollback>(transaction, rq)?.end()
}

/// Whether a transacted key service can go ahead with the transaction
/// `transaction`, of either kind.
pub(super) fn validate(rq: &Requestor<'_>, transaction: Handle) -> NtResult {
    match handle::lookup::<RegistryTransaction, Enlist>(transaction, rq) {
        Ok(found) => {
            if !*found.active.lock() {
                return Err(nk_ntabi::nt_err!(STATUS_TRANSACTION_NOT_ACTIVE));
            }
        }
        Err(error) if error == nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH) => {
            handle::lookup::<crate::transaction::Transaction, handle::NoAccess>(transaction, rq)?;
        }
        Err(error) => return Err(error),
    }
    Ok(NtSuccess::SUCCESS)
}
