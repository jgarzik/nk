//! Exports implemented in `kernel/tm` (Kernel Transaction Manager).

use super::super::{Export, NT, State};
use crate::ob::object;
use crate::svc::zw_export as zw;
use crate::tm;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export_variable!(
        Implemented,
        "TmTransactionManagerObjectType",
        object::TmTransactionManagerObjectType
    ),
    export_variable!(
        Implemented,
        "TmResourceManagerObjectType",
        object::TmResourceManagerObjectType
    ),
    export_variable!(
        Implemented,
        "TmEnlistmentObjectType",
        object::TmEnlistmentObjectType
    ),
    export_variable!(
        Implemented,
        "TmTransactionObjectType",
        object::TmTransactionObjectType
    ),
    export!(Implemented, tm::TmCreateEnlistment),
    export!(Implemented, tm::TmEnableCallbacks),
    export!(Implemented, tm::TmPrePrepareComplete),
    export!(Implemented, tm::TmPrepareComplete),
    export!(Implemented, tm::TmCommitComplete),
    export!(Implemented, tm::TmRollbackComplete),
    export!(Implemented, tm::TmRollbackEnlistment),
    export!(Implemented, tm::TmReadOnlyEnlistment),
    export!(Implemented, tm::TmRecoverResourceManager),
    export!(Implemented, tm::TmReferenceEnlistmentKey),
    export!(Implemented, tm::TmDereferenceEnlistmentKey),
    export!(Implemented, tm::TmRequestOutcomeEnlistment),
    export!(Implemented, tm::TmGetTransactionId),
    export!(Implemented, tm::TmIsTransactionActive),
    export!(Implemented, tm::TmIsKTMCommitCoordinator),
    export!(Implemented, tm::TmCurrentTransaction),
    export!(Implemented, zw::ZwCreateTransactionManager),
    export!(Implemented, zw::ZwOpenTransactionManager),
    export!(Implemented, zw::ZwQueryInformationTransactionManager),
    export!(Implemented, zw::ZwSetInformationTransactionManager),
    export!(Implemented, zw::ZwRecoverTransactionManager),
    export!(Implemented, zw::ZwRollforwardTransactionManager),
    export!(Implemented, zw::ZwRenameTransactionManager),
    export!(Implemented, zw::ZwCreateResourceManager),
    export!(Implemented, zw::ZwOpenResourceManager),
    export!(Implemented, zw::ZwQueryInformationResourceManager),
    export!(Implemented, zw::ZwSetInformationResourceManager),
    export!(Implemented, zw::ZwRecoverResourceManager),
    export!(Implemented, zw::ZwGetNotificationResourceManager),
    export!(Implemented, zw::ZwCreateTransaction),
    export!(Implemented, zw::ZwOpenTransaction),
    export!(Implemented, zw::ZwCommitTransaction),
    export!(Implemented, zw::ZwRollbackTransaction),
    export!(Implemented, zw::ZwQueryInformationTransaction),
    export!(Implemented, zw::ZwSetInformationTransaction),
    export!(Implemented, zw::ZwEnumerateTransactionObject),
    export!(Implemented, zw::ZwFreezeTransactions),
    export!(Implemented, zw::ZwThawTransactions),
    export!(Implemented, zw::ZwCreateEnlistment),
    export!(Implemented, zw::ZwOpenEnlistment),
    export!(Implemented, zw::ZwQueryInformationEnlistment),
    export!(Implemented, zw::ZwSetInformationEnlistment),
    export!(Implemented, zw::ZwPrePrepareComplete),
    export!(Implemented, zw::ZwPrepareComplete),
    export!(Implemented, zw::ZwCommitComplete),
    export!(Implemented, zw::ZwRollbackComplete),
    export!(Implemented, zw::ZwRollbackEnlistment),
    export!(Implemented, zw::ZwReadOnlyEnlistment),
    export!(Implemented, zw::ZwRecoverEnlistment),
    export!(Implemented, zw::ZwSinglePhaseReject),
    export!(Implemented, zw::ZwPrePrepareEnlistment),
    export!(Implemented, zw::ZwPrepareEnlistment),
    export!(Implemented, zw::ZwCommitEnlistment),
];
