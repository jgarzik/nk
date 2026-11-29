//! Kernel Transaction Manager (KTM) routines imported by `fltmgr.sys`
//! (Phase 12): each stops the system, naming itself, if called. A name leaves
//! this list in the commit that implements the routine.

#![allow(non_snake_case, non_upper_case_globals)]

use super::super::{Export, NT, State};

trap_list!(
    TmCommitComplete,
    TmCreateEnlistment,
    TmEnableCallbacks,
    TmPrePrepareComplete,
    TmPrepareComplete,
    TmReadOnlyEnlistment,
    TmRollbackComplete,
    TmRollbackEnlistment,
);
