//! Pure KTM 2-Phase Commit (2PC) transaction and enlistment state machine.

use alloc::vec::Vec;

/// Windows `TRANSACTION_NOTIFY_*` bitmask constants (`ktmtypes.h`).
pub const TRANSACTION_NOTIFY_PREPREPARE: u32 = 0x0000_0001;
pub const TRANSACTION_NOTIFY_PREPARE: u32 = 0x0000_0002;
pub const TRANSACTION_NOTIFY_COMMIT: u32 = 0x0000_0004;
pub const TRANSACTION_NOTIFY_ROLLBACK: u32 = 0x0000_0008;
pub const TRANSACTION_NOTIFY_PREPREPARE_COMPLETE: u32 = 0x0000_0010;
pub const TRANSACTION_NOTIFY_PREPARE_COMPLETE: u32 = 0x0000_0020;
pub const TRANSACTION_NOTIFY_COMMIT_COMPLETE: u32 = 0x0000_0040;
pub const TRANSACTION_NOTIFY_ROLLBACK_COMPLETE: u32 = 0x0000_0080;
pub const TRANSACTION_NOTIFY_RECOVER: u32 = 0x0000_0100;
pub const TRANSACTION_NOTIFY_SINGLE_PHASE_COMMIT: u32 = 0x0000_0200;
pub const TRANSACTION_NOTIFY_DELEGATE_COMMIT: u32 = 0x0000_0400;
pub const TRANSACTION_NOTIFY_RECOVER_QUERY: u32 = 0x0000_0800;
pub const TRANSACTION_NOTIFY_ENLIST_PREPREPARE: u32 = 0x0000_1000;
pub const TRANSACTION_NOTIFY_LAST_RECOVER: u32 = 0x0000_2000;
pub const TRANSACTION_NOTIFY_INDOUBT: u32 = 0x0000_4000;
pub const TRANSACTION_NOTIFY_PROPAGATE_PULL: u32 = 0x0000_8000;
pub const TRANSACTION_NOTIFY_PROPAGATE_PUSH: u32 = 0x0001_0000;
pub const TRANSACTION_NOTIFY_MARSHAL: u32 = 0x0002_0000;
pub const TRANSACTION_NOTIFY_ENLIST_MASK: u32 = 0x0004_0000;
pub const TRANSACTION_NOTIFY_RM_DISCONNECTED: u32 = 0x0100_0000;
pub const TRANSACTION_NOTIFY_TM_ONLINE: u32 = 0x0200_0000;
pub const TRANSACTION_NOTIFY_COMMIT_REQUEST: u32 = 0x0400_0000;
pub const TRANSACTION_NOTIFY_PROMOTE: u32 = 0x0800_0000;
pub const TRANSACTION_NOTIFY_PROMOTE_NEW: u32 = 0x1000_0000;
pub const TRANSACTION_NOTIFY_REQUEST_OUTCOME: u32 = 0x2000_0000;
pub const TRANSACTION_NOTIFY_COMMIT_FINALIZE: u32 = 0x4000_0000;

/// Windows `TRANSACTION_OUTCOME` enum values (`wdm.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Outcome {
    Undetermined = 1,
    Committed = 2,
    Aborted = 3,
}

/// Windows `TRANSACTION_STATE` enum values (`wdm.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum TxState {
    Normal = 1,
    Indoubt = 2,
    CommittedNotify = 3,
}

/// Internal 2PC phase of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Active,
    PrePreparing,
    Preparing,
    Committing,
    Committed,
    RollingBack,
    RolledBack,
}

/// Per-enlistment 2PC state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnlistmentPhase {
    Active,
    PrePreparing,
    PrePrepared,
    Preparing,
    Prepared,
    Committing,
    Committed,
    RollingBack,
    RolledBack,
    ReadOnly,
}

/// State transition errors mapped directly to `STATUS_TRANSACTION_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxError {
    AlreadyCommitted,
    AlreadyAborted,
    NotActive,
    InvalidState,
    UnknownEnlistment,
}

/// One notification to dispatch to an enlistment's resource manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyAction {
    pub enlistment_id: u64,
    pub mask: u32,
}

#[derive(Debug, Clone)]
struct EnlistmentEntry {
    id: u64,
    mask: u32,
    phase: EnlistmentPhase,
}

/// Pure 2-Phase Commit state machine for a single transaction.
#[derive(Debug, Clone)]
pub struct TransactionMachine {
    phase: Phase,
    outcome: Outcome,
    next_id: u64,
    enlistments: Vec<EnlistmentEntry>,
}

impl TransactionMachine {
    pub fn new() -> Self {
        Self {
            phase: Phase::Active,
            outcome: Outcome::Undetermined,
            next_id: 1,
            enlistments: Vec::new(),
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    pub fn tx_state(&self) -> TxState {
        match self.phase {
            Phase::Committed => TxState::CommittedNotify,
            _ => TxState::Normal,
        }
    }

    pub fn is_active(&self) -> bool {
        self.phase == Phase::Active
    }

    pub fn is_finished(&self) -> bool {
        matches!(self.phase, Phase::Committed | Phase::RolledBack)
    }

    /// Enroll a new enlistment with `notification_mask`.
    pub fn enlist(&mut self, notification_mask: u32) -> Result<u64, TxError> {
        match self.phase {
            Phase::Active | Phase::PrePreparing => {
                let id = self.next_id;
                self.next_id += 1;
                self.enlistments.push(EnlistmentEntry {
                    id,
                    mask: notification_mask,
                    phase: EnlistmentPhase::Active,
                });
                Ok(id)
            }
            Phase::Committed => Err(TxError::AlreadyCommitted),
            Phase::RollingBack | Phase::RolledBack => Err(TxError::AlreadyAborted),
            Phase::Preparing | Phase::Committing => Err(TxError::NotActive),
        }
    }

    /// Begin commit (`NtCommitTransaction`). Returns the first wave of
    /// notifications to dispatch to resource managers.
    pub fn begin_commit(&mut self) -> Result<Vec<NotifyAction>, TxError> {
        match self.phase {
            Phase::Active => {}
            Phase::Committed | Phase::Committing => return Err(TxError::AlreadyCommitted),
            Phase::RollingBack | Phase::RolledBack => return Err(TxError::AlreadyAborted),
            Phase::PrePreparing | Phase::Preparing => return Err(TxError::NotActive),
        }
        Ok(self.enter_pre_prepare())
    }

    /// Begin rollback (`NtRollbackTransaction`). Returns `ROLLBACK`
    /// notifications for all non-read-only enlistments.
    pub fn begin_rollback(&mut self) -> Result<Vec<NotifyAction>, TxError> {
        match self.phase {
            Phase::Committed | Phase::Committing => return Err(TxError::AlreadyCommitted),
            Phase::RollingBack | Phase::RolledBack => return Err(TxError::AlreadyAborted),
            Phase::Active | Phase::PrePreparing | Phase::Preparing => {}
        }
        Ok(self.enter_rollback(None))
    }

    /// An enlistment completed `PREPREPARE`.
    pub fn pre_prepare_complete(&mut self, id: u64) -> Result<Vec<NotifyAction>, TxError> {
        if self.phase != Phase::PrePreparing {
            return Err(TxError::InvalidState);
        }
        let en = self
            .enlistments
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(TxError::UnknownEnlistment)?;
        if en.phase != EnlistmentPhase::PrePreparing {
            return Err(TxError::InvalidState);
        }
        en.phase = EnlistmentPhase::PrePrepared;
        if self
            .enlistments
            .iter()
            .all(|e| e.phase != EnlistmentPhase::PrePreparing)
        {
            return Ok(self.enter_prepare());
        }
        Ok(Vec::new())
    }

    /// An enlistment voted ready on `PREPARE`.
    pub fn prepare_complete(&mut self, id: u64) -> Result<Vec<NotifyAction>, TxError> {
        if self.phase != Phase::Preparing {
            return Err(TxError::InvalidState);
        }
        let en = self
            .enlistments
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(TxError::UnknownEnlistment)?;
        if en.phase != EnlistmentPhase::Preparing {
            return Err(TxError::InvalidState);
        }
        en.phase = EnlistmentPhase::Prepared;
        if self
            .enlistments
            .iter()
            .all(|e| e.phase != EnlistmentPhase::Preparing)
        {
            return Ok(self.enter_commit());
        }
        Ok(Vec::new())
    }

    /// An enlistment finished `COMMIT`.
    pub fn commit_complete(&mut self, id: u64) -> Result<Vec<NotifyAction>, TxError> {
        if self.phase != Phase::Committing {
            return Err(TxError::InvalidState);
        }
        let en = self
            .enlistments
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(TxError::UnknownEnlistment)?;
        if en.phase != EnlistmentPhase::Committing {
            return Err(TxError::InvalidState);
        }
        en.phase = EnlistmentPhase::Committed;
        if self
            .enlistments
            .iter()
            .all(|e| e.phase != EnlistmentPhase::Committing)
        {
            self.phase = Phase::Committed;
            self.outcome = Outcome::Committed;
        }
        Ok(Vec::new())
    }

    /// An enlistment finished `ROLLBACK`.
    pub fn rollback_complete(&mut self, id: u64) -> Result<Vec<NotifyAction>, TxError> {
        if self.phase != Phase::RollingBack {
            return Err(TxError::InvalidState);
        }
        let en = self
            .enlistments
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(TxError::UnknownEnlistment)?;
        if en.phase != EnlistmentPhase::RollingBack {
            return Err(TxError::InvalidState);
        }
        en.phase = EnlistmentPhase::RolledBack;
        if self
            .enlistments
            .iter()
            .all(|e| e.phase != EnlistmentPhase::RollingBack)
        {
            self.phase = Phase::RolledBack;
            self.outcome = Outcome::Aborted;
        }
        Ok(Vec::new())
    }

    /// An enlistment votes to abort the transaction (`TmRollbackEnlistment`).
    pub fn rollback_enlistment(&mut self, id: u64) -> Result<Vec<NotifyAction>, TxError> {
        if !self.enlistments.iter().any(|e| e.id == id) {
            return Err(TxError::UnknownEnlistment);
        }
        match self.phase {
            Phase::Committed | Phase::Committing => return Err(TxError::AlreadyCommitted),
            Phase::RolledBack => return Err(TxError::AlreadyAborted),
            Phase::Active | Phase::PrePreparing | Phase::Preparing | Phase::RollingBack => {}
        }
        Ok(self.enter_rollback(Some(id)))
    }

    /// Mark an enlistment read-only (`TmReadOnlyEnlistment`), removing it from
    /// remaining phases and advancing the transaction if it was the last waiter.
    pub fn read_only(&mut self, id: u64) -> Result<Vec<NotifyAction>, TxError> {
        let en = self
            .enlistments
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(TxError::UnknownEnlistment)?;
        en.phase = EnlistmentPhase::ReadOnly;
        match self.phase {
            Phase::PrePreparing
                if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::PrePreparing) =>
            {
                Ok(self.enter_prepare())
            }
            Phase::Preparing
                if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::Preparing) =>
            {
                Ok(self.enter_commit())
            }
            Phase::Committing
                if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::Committing) =>
            {
                self.phase = Phase::Committed;
                self.outcome = Outcome::Committed;
                Ok(Vec::new())
            }
            Phase::RollingBack
                if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::RollingBack) =>
            {
                self.phase = Phase::RolledBack;
                self.outcome = Outcome::Aborted;
                Ok(Vec::new())
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Remove an enlistment whose object is being destroyed or whose creation
    /// failed after enrollment, advancing or aborting the transaction so no
    /// phase can stall waiting for a vanished participant.
    pub fn remove_enlistment(&mut self, id: u64) -> Vec<NotifyAction> {
        let Some(pos) = self.enlistments.iter().position(|e| e.id == id) else {
            return Vec::new();
        };
        let removed = self.enlistments.remove(pos);
        match self.phase {
            Phase::Active | Phase::Committed | Phase::RolledBack => Vec::new(),
            Phase::PrePreparing => {
                if removed.phase == EnlistmentPhase::PrePreparing {
                    // Participant disappeared mid-PrePrepare without voting ready: abort.
                    self.enter_rollback(None)
                } else if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::PrePreparing)
                {
                    self.enter_prepare()
                } else {
                    Vec::new()
                }
            }
            Phase::Preparing => {
                if removed.phase == EnlistmentPhase::Preparing {
                    // Voting participant disappeared mid-Prepare: abort peers.
                    self.enter_rollback(None)
                } else if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::Preparing)
                {
                    self.enter_commit()
                } else {
                    Vec::new()
                }
            }
            Phase::Committing => {
                // Past point of no return: resolve removed participant's pending ack.
                if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::Committing)
                {
                    self.phase = Phase::Committed;
                    self.outcome = Outcome::Committed;
                }
                Vec::new()
            }
            Phase::RollingBack => {
                if self
                    .enlistments
                    .iter()
                    .all(|e| e.phase != EnlistmentPhase::RollingBack)
                {
                    self.phase = Phase::RolledBack;
                    self.outcome = Outcome::Aborted;
                }
                Vec::new()
            }
        }
    }

    /// Abort the transaction when durable WAL persistence fails before a
    /// `Prepare` or `Commit` decision wave is delivered to any RM (`TM-2`).
    ///
    /// When `notifying_rollback` is `true` (e.g., WAL `Commit` failed after RMs
    /// already prepared and are now receiving `TRANSACTION_NOTIFY_ROLLBACK`),
    /// prepared enlistments subscribed to rollback transition into
    /// `EnlistmentPhase::RollingBack` and the transaction enters
    /// `Phase::RollingBack` so their subsequent `TmRollbackComplete` calls
    /// succeed instead of failing with `InvalidState`.
    pub fn fail_durability(&mut self, notifying_rollback: bool) {
        self.outcome = Outcome::Aborted;
        if notifying_rollback {
            let mut any_rolling_back = false;
            for en in &mut self.enlistments {
                if en.phase != EnlistmentPhase::ReadOnly {
                    if (en.mask & TRANSACTION_NOTIFY_ROLLBACK) != 0 {
                        en.phase = EnlistmentPhase::RollingBack;
                        any_rolling_back = true;
                    } else {
                        en.phase = EnlistmentPhase::RolledBack;
                    }
                }
            }
            self.phase = if any_rolling_back {
                Phase::RollingBack
            } else {
                Phase::RolledBack
            };
        } else {
            self.phase = Phase::RolledBack;
            for en in &mut self.enlistments {
                if en.phase != EnlistmentPhase::ReadOnly {
                    en.phase = EnlistmentPhase::RolledBack;
                }
            }
        }
    }

    fn enter_pre_prepare(&mut self) -> Vec<NotifyAction> {
        let mut actions = Vec::new();
        for en in &mut self.enlistments {
            if en.phase != EnlistmentPhase::ReadOnly
                && (en.mask & TRANSACTION_NOTIFY_PREPREPARE) != 0
            {
                en.phase = EnlistmentPhase::PrePreparing;
                actions.push(NotifyAction {
                    enlistment_id: en.id,
                    mask: TRANSACTION_NOTIFY_PREPREPARE,
                });
            }
        }
        if actions.is_empty() {
            return self.enter_prepare();
        }
        self.phase = Phase::PrePreparing;
        actions
    }

    fn enter_prepare(&mut self) -> Vec<NotifyAction> {
        let mut actions = Vec::new();
        for en in &mut self.enlistments {
            if en.phase != EnlistmentPhase::ReadOnly && (en.mask & TRANSACTION_NOTIFY_PREPARE) != 0
            {
                en.phase = EnlistmentPhase::Preparing;
                actions.push(NotifyAction {
                    enlistment_id: en.id,
                    mask: TRANSACTION_NOTIFY_PREPARE,
                });
            }
        }
        if actions.is_empty() {
            return self.enter_commit();
        }
        self.phase = Phase::Preparing;
        actions
    }

    fn enter_commit(&mut self) -> Vec<NotifyAction> {
        // Point of no return: outcome is Committed once we enter Commit.
        self.outcome = Outcome::Committed;
        let mut actions = Vec::new();
        for en in &mut self.enlistments {
            if en.phase != EnlistmentPhase::ReadOnly && (en.mask & TRANSACTION_NOTIFY_COMMIT) != 0 {
                en.phase = EnlistmentPhase::Committing;
                actions.push(NotifyAction {
                    enlistment_id: en.id,
                    mask: TRANSACTION_NOTIFY_COMMIT,
                });
            }
        }
        if actions.is_empty() {
            self.phase = Phase::Committed;
        } else {
            self.phase = Phase::Committing;
        }
        actions
    }

    fn enter_rollback(&mut self, initiator: Option<u64>) -> Vec<NotifyAction> {
        self.outcome = Outcome::Aborted;
        let mut actions = Vec::new();
        for en in &mut self.enlistments {
            if Some(en.id) == initiator {
                en.phase = EnlistmentPhase::RolledBack;
                continue;
            }
            if matches!(
                en.phase,
                EnlistmentPhase::ReadOnly
                    | EnlistmentPhase::RollingBack
                    | EnlistmentPhase::RolledBack
            ) {
                continue;
            }
            if (en.mask & TRANSACTION_NOTIFY_ROLLBACK) != 0 {
                en.phase = EnlistmentPhase::RollingBack;
                actions.push(NotifyAction {
                    enlistment_id: en.id,
                    mask: TRANSACTION_NOTIFY_ROLLBACK,
                });
            } else {
                en.phase = EnlistmentPhase::RolledBack;
            }
        }
        if self
            .enlistments
            .iter()
            .all(|e| e.phase != EnlistmentPhase::RollingBack)
        {
            self.phase = Phase::RolledBack;
        } else {
            self.phase = Phase::RollingBack;
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_MASK: u32 = TRANSACTION_NOTIFY_PREPREPARE
        | TRANSACTION_NOTIFY_PREPARE
        | TRANSACTION_NOTIFY_COMMIT
        | TRANSACTION_NOTIFY_ROLLBACK;

    #[test]
    fn empty_transaction_commits_and_rolls_back_immediately() {
        let mut tx = TransactionMachine::new();
        assert!(tx.is_active());
        let acts = tx.begin_commit().unwrap();
        assert!(acts.is_empty());
        assert_eq!(tx.phase(), Phase::Committed);
        assert_eq!(tx.outcome(), Outcome::Committed);
        assert_eq!(tx.begin_commit(), Err(TxError::AlreadyCommitted));
        assert_eq!(tx.begin_rollback(), Err(TxError::AlreadyCommitted));

        let mut tx2 = TransactionMachine::new();
        let acts2 = tx2.begin_rollback().unwrap();
        assert!(acts2.is_empty());
        assert_eq!(tx2.phase(), Phase::RolledBack);
        assert_eq!(tx2.outcome(), Outcome::Aborted);
        assert_eq!(tx2.begin_commit(), Err(TxError::AlreadyAborted));
    }

    #[test]
    fn two_phase_commit_full_sequence() {
        let mut tx = TransactionMachine::new();
        let e1 = tx.enlist(FULL_MASK).unwrap();
        let e2 = tx
            .enlist(
                TRANSACTION_NOTIFY_PREPARE
                    | TRANSACTION_NOTIFY_COMMIT
                    | TRANSACTION_NOTIFY_ROLLBACK,
            )
            .unwrap();

        let a = tx.begin_commit().unwrap();
        assert_eq!(
            a,
            alloc::vec![NotifyAction {
                enlistment_id: e1,
                mask: TRANSACTION_NOTIFY_PREPREPARE
            }]
        );
        assert_eq!(tx.phase(), Phase::PrePreparing);

        let a = tx.pre_prepare_complete(e1).unwrap();
        assert_eq!(tx.phase(), Phase::Preparing);
        assert_eq!(a.len(), 2);
        assert_eq!(
            a[0],
            NotifyAction {
                enlistment_id: e1,
                mask: TRANSACTION_NOTIFY_PREPARE
            }
        );
        assert_eq!(
            a[1],
            NotifyAction {
                enlistment_id: e2,
                mask: TRANSACTION_NOTIFY_PREPARE
            }
        );

        assert!(tx.prepare_complete(e1).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::Preparing);
        let a = tx.prepare_complete(e2).unwrap();
        assert_eq!(tx.phase(), Phase::Committing);
        assert_eq!(tx.outcome(), Outcome::Committed);
        assert_eq!(a.len(), 2);

        assert!(tx.commit_complete(e1).unwrap().is_empty());
        assert!(tx.commit_complete(e2).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::Committed);
    }

    #[test]
    fn vote_abort_during_prepare_rolls_back_peers() {
        let mut tx = TransactionMachine::new();
        let e1 = tx
            .enlist(
                TRANSACTION_NOTIFY_PREPARE
                    | TRANSACTION_NOTIFY_COMMIT
                    | TRANSACTION_NOTIFY_ROLLBACK,
            )
            .unwrap();
        let e2 = tx
            .enlist(
                TRANSACTION_NOTIFY_PREPARE
                    | TRANSACTION_NOTIFY_COMMIT
                    | TRANSACTION_NOTIFY_ROLLBACK,
            )
            .unwrap();

        let _ = tx.begin_commit().unwrap();
        assert!(tx.prepare_complete(e1).unwrap().is_empty());
        let rb = tx.rollback_enlistment(e2).unwrap();
        assert_eq!(tx.phase(), Phase::RollingBack);
        assert_eq!(tx.outcome(), Outcome::Aborted);
        assert_eq!(
            rb,
            alloc::vec![NotifyAction {
                enlistment_id: e1,
                mask: TRANSACTION_NOTIFY_ROLLBACK
            }]
        );
        assert!(tx.rollback_complete(e1).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::RolledBack);
    }

    #[test]
    fn read_only_enlistment_advances_quorum() {
        let mut tx = TransactionMachine::new();
        let e1 = tx
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT)
            .unwrap();
        let _ = tx.begin_commit().unwrap();
        let a = tx.read_only(e1).unwrap();
        assert!(a.is_empty());
        assert_eq!(tx.phase(), Phase::Committed);
        assert_eq!(tx.outcome(), Outcome::Committed);
    }

    #[test]
    fn removing_enlistment_during_prepare_aborts_and_notifies_peers() {
        let mut tx = TransactionMachine::new();
        let e1 = tx
            .enlist(
                TRANSACTION_NOTIFY_PREPARE
                    | TRANSACTION_NOTIFY_COMMIT
                    | TRANSACTION_NOTIFY_ROLLBACK,
            )
            .unwrap();
        let e2 = tx
            .enlist(
                TRANSACTION_NOTIFY_PREPARE
                    | TRANSACTION_NOTIFY_COMMIT
                    | TRANSACTION_NOTIFY_ROLLBACK,
            )
            .unwrap();
        let _ = tx.begin_commit().unwrap();
        assert!(tx.prepare_complete(e1).unwrap().is_empty());
        // e2 disappears mid-Prepare: transaction must roll back and notify e1.
        let rb = tx.remove_enlistment(e2);
        assert_eq!(tx.phase(), Phase::RollingBack);
        assert_eq!(tx.outcome(), Outcome::Aborted);
        assert_eq!(
            rb,
            alloc::vec![NotifyAction {
                enlistment_id: e1,
                mask: TRANSACTION_NOTIFY_ROLLBACK
            }]
        );
        // If e1 also disappears while rolling back, transaction finishes cleanly.
        assert!(tx.remove_enlistment(e1).is_empty());
        assert_eq!(tx.phase(), Phase::RolledBack);
        assert!(tx.is_finished());
    }

    #[test]
    fn removing_enlistment_during_commit_completes_quorum() {
        let mut tx = TransactionMachine::new();
        let e1 = tx
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT)
            .unwrap();
        let _ = tx.begin_commit().unwrap();
        let _ = tx.prepare_complete(e1).unwrap();
        assert_eq!(tx.phase(), Phase::Committing);
        assert!(tx.remove_enlistment(e1).is_empty());
        assert_eq!(tx.phase(), Phase::Committed);
        assert_eq!(tx.outcome(), Outcome::Committed);
        assert!(tx.is_finished());
    }

    #[test]
    fn tx_state_and_enlist_and_begin_error_transitions() {
        let mut tx = TransactionMachine::new();
        assert_eq!(tx.tx_state(), TxState::Normal);
        let e1 = tx.enlist(FULL_MASK).unwrap();
        let e2 = tx.enlist(FULL_MASK).unwrap();

        // Enter PrePreparing: enlist is still allowed; begin_commit fails NotActive.
        let acts = tx.begin_commit().unwrap();
        assert_eq!(acts.len(), 2);
        assert_eq!(tx.phase(), Phase::PrePreparing);
        assert_eq!(tx.tx_state(), TxState::Normal);
        assert_eq!(tx.begin_commit(), Err(TxError::NotActive));
        let e3 = tx.enlist(TRANSACTION_NOTIFY_COMMIT).unwrap();

        // Invalid phase calls while PrePreparing.
        assert_eq!(tx.prepare_complete(e1), Err(TxError::InvalidState));
        assert_eq!(tx.commit_complete(e1), Err(TxError::InvalidState));
        assert_eq!(tx.rollback_complete(e1), Err(TxError::InvalidState));
        assert_eq!(
            tx.pre_prepare_complete(999),
            Err(TxError::UnknownEnlistment)
        );
        // e3 wasn't sent PREPREPARE so pre_prepare_complete rejects it.
        assert_eq!(tx.pre_prepare_complete(e3), Err(TxError::InvalidState));

        // Partial PrePrepare completion leaves transaction in PrePreparing.
        assert!(tx.pre_prepare_complete(e1).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::PrePreparing);
        // Duplicate pre_prepare_complete is rejected.
        assert_eq!(tx.pre_prepare_complete(e1), Err(TxError::InvalidState));

        // Completing second moves to Preparing (e3 has no PREPARE bit -> skipped).
        let prep = tx.pre_prepare_complete(e2).unwrap();
        assert_eq!(tx.phase(), Phase::Preparing);
        assert_eq!(prep.len(), 2);
        assert_eq!(tx.enlist(FULL_MASK), Err(TxError::NotActive));
        assert_eq!(tx.begin_commit(), Err(TxError::NotActive));
        assert_eq!(tx.pre_prepare_complete(e1), Err(TxError::InvalidState));
        assert_eq!(tx.prepare_complete(999), Err(TxError::UnknownEnlistment));
        assert_eq!(tx.prepare_complete(e3), Err(TxError::InvalidState));

        assert!(tx.prepare_complete(e1).unwrap().is_empty());
        assert_eq!(tx.prepare_complete(e1), Err(TxError::InvalidState));
        let comm = tx.prepare_complete(e2).unwrap();
        assert_eq!(tx.phase(), Phase::Committing);
        assert_eq!(comm.len(), 3);

        // While Committing, enlist/begin_commit/begin_rollback/rollback_enlistment fail.
        assert_eq!(tx.enlist(FULL_MASK), Err(TxError::NotActive));
        assert_eq!(tx.begin_commit(), Err(TxError::AlreadyCommitted));
        assert_eq!(tx.begin_rollback(), Err(TxError::AlreadyCommitted));
        assert_eq!(tx.rollback_enlistment(e1), Err(TxError::AlreadyCommitted));
        assert_eq!(tx.commit_complete(999), Err(TxError::UnknownEnlistment));

        assert!(tx.commit_complete(e1).unwrap().is_empty());
        assert_eq!(tx.commit_complete(e1), Err(TxError::InvalidState));
        assert!(tx.commit_complete(e2).unwrap().is_empty());
        assert!(tx.commit_complete(e3).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::Committed);
        assert_eq!(tx.tx_state(), TxState::CommittedNotify);
        assert_eq!(tx.enlist(FULL_MASK), Err(TxError::AlreadyCommitted));
        assert_eq!(tx.rollback_enlistment(e1), Err(TxError::AlreadyCommitted));
        assert_eq!(tx.commit_complete(e1), Err(TxError::InvalidState));
    }

    #[test]
    fn rollback_paths_errors_and_partial_completions() {
        let mut tx = TransactionMachine::new();
        let e1 = tx.enlist(FULL_MASK).unwrap();
        let e2 = tx.enlist(FULL_MASK).unwrap();
        let e3 = tx.enlist(TRANSACTION_NOTIFY_PREPARE).unwrap(); // no ROLLBACK bit
        let e4 = tx.enlist(FULL_MASK).unwrap();
        assert!(tx.read_only(e4).unwrap().is_empty()); // ReadOnly skipped on rollback
        assert_eq!(tx.rollback_enlistment(999), Err(TxError::UnknownEnlistment));

        // Rollback directly from Active: e1 and e2 get ROLLBACK, e3 completes silently, e4 skipped.
        let rb = tx.begin_rollback().unwrap();
        assert_eq!(tx.phase(), Phase::RollingBack);
        assert_eq!(rb.len(), 2);
        assert_eq!(tx.enlist(FULL_MASK), Err(TxError::AlreadyAborted));
        assert_eq!(tx.begin_commit(), Err(TxError::AlreadyAborted));
        assert_eq!(tx.begin_rollback(), Err(TxError::AlreadyAborted));
        assert_eq!(tx.rollback_complete(999), Err(TxError::UnknownEnlistment));
        assert_eq!(tx.rollback_complete(e3), Err(TxError::InvalidState));

        // Second rollback_enlistment while already RollingBack marks initiator rolled back
        // and skips peers already RollingBack / RolledBack / ReadOnly.
        let rb2 = tx.rollback_enlistment(e1).unwrap();
        assert!(rb2.is_empty());
        assert_eq!(tx.phase(), Phase::RollingBack);
        // e1 is now RolledBack, so rollback_complete(e1) is invalid.
        assert_eq!(tx.rollback_complete(e1), Err(TxError::InvalidState));

        // Complete rollback for e2 -> RolledBack.
        assert!(tx.rollback_complete(e2).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::RolledBack);
        assert_eq!(tx.enlist(FULL_MASK), Err(TxError::AlreadyAborted));
        assert_eq!(tx.begin_rollback(), Err(TxError::AlreadyAborted));
        assert_eq!(tx.rollback_enlistment(e1), Err(TxError::AlreadyAborted));
        assert_eq!(tx.rollback_complete(e2), Err(TxError::InvalidState));

        // Partial rollback_complete with two RollingBack enlistments.
        let mut tx2 = TransactionMachine::new();
        let a = tx2.enlist(TRANSACTION_NOTIFY_ROLLBACK).unwrap();
        let b = tx2.enlist(TRANSACTION_NOTIFY_ROLLBACK).unwrap();
        assert_eq!(tx2.begin_rollback().unwrap().len(), 2);
        assert!(tx2.rollback_complete(a).unwrap().is_empty());
        assert_eq!(tx2.phase(), Phase::RollingBack);
        assert!(tx2.rollback_complete(b).unwrap().is_empty());
        assert_eq!(tx2.phase(), Phase::RolledBack);
    }

    #[test]
    fn read_only_advances_every_active_phase() {
        // PrePreparing -> Preparing -> Committing -> Committed via read_only.
        let mut tx = TransactionMachine::new();
        assert_eq!(tx.read_only(999), Err(TxError::UnknownEnlistment));
        let e1 = tx.enlist(FULL_MASK).unwrap();
        let e2 = tx.enlist(FULL_MASK).unwrap();
        let _ = tx.begin_commit().unwrap();
        assert_eq!(tx.phase(), Phase::PrePreparing);
        // First read_only leaves e2 still PrePreparing.
        assert!(tx.read_only(e1).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::PrePreparing);
        // Second read_only finishes PrePreparing; both are ReadOnly so commit finishes immediately.
        assert!(tx.read_only(e2).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::Committed);

        // PrePreparing -> Preparing (when another enlistment still needs PREPARE).
        let mut tx_pp = TransactionMachine::new();
        let p1 = tx_pp.enlist(TRANSACTION_NOTIFY_PREPREPARE).unwrap();
        let p2 = tx_pp
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT)
            .unwrap();
        let _ = tx_pp.begin_commit().unwrap();
        assert_eq!(tx_pp.phase(), Phase::PrePreparing);
        let prep_acts = tx_pp.read_only(p1).unwrap();
        assert_eq!(tx_pp.phase(), Phase::Preparing);
        assert_eq!(
            prep_acts,
            alloc::vec![NotifyAction {
                enlistment_id: p2,
                mask: TRANSACTION_NOTIFY_PREPARE
            }]
        );
        // Committing -> Committed via read_only.
        let comm_acts = tx_pp.prepare_complete(p2).unwrap();
        assert_eq!(tx_pp.phase(), Phase::Committing);
        assert_eq!(comm_acts.len(), 1);
        assert!(tx_pp.read_only(p2).unwrap().is_empty());
        assert_eq!(tx_pp.phase(), Phase::Committed);
        assert_eq!(tx_pp.outcome(), Outcome::Committed);

        // RollingBack -> RolledBack via read_only.
        let mut tx_rb = TransactionMachine::new();
        let r1 = tx_rb.enlist(TRANSACTION_NOTIFY_ROLLBACK).unwrap();
        let r2 = tx_rb.enlist(TRANSACTION_NOTIFY_ROLLBACK).unwrap();
        let _ = tx_rb.begin_rollback().unwrap();
        assert!(tx_rb.read_only(r1).unwrap().is_empty());
        assert_eq!(tx_rb.phase(), Phase::RollingBack);
        assert!(tx_rb.read_only(r2).unwrap().is_empty());
        assert_eq!(tx_rb.phase(), Phase::RolledBack);
        assert_eq!(tx_rb.outcome(), Outcome::Aborted);
    }

    #[test]
    fn remove_enlistment_across_all_phases() {
        // Unknown id and Active / Committed / RolledBack removals are no-ops.
        let mut tx = TransactionMachine::new();
        assert!(tx.remove_enlistment(42).is_empty());
        let e_act = tx.enlist(FULL_MASK).unwrap();
        assert!(tx.remove_enlistment(e_act).is_empty());
        assert_eq!(tx.phase(), Phase::Active);

        // PrePreparing: removing non-PrePreparing peer is a no-op; removing
        // a PrePreparing peer aborts and notifies surviving peers.
        let e1 = tx.enlist(FULL_MASK).unwrap();
        let e2 = tx
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_ROLLBACK)
            .unwrap();
        let e3 = tx.enlist(TRANSACTION_NOTIFY_ROLLBACK).unwrap();
        let _ = tx.begin_commit().unwrap();
        assert_eq!(tx.phase(), Phase::PrePreparing);
        // e3 is Active (not PrePreparing), so removing it keeps PrePreparing.
        assert!(tx.remove_enlistment(e3).is_empty());
        assert_eq!(tx.phase(), Phase::PrePreparing);
        // Removing e1 (PrePreparing) aborts and notifies e2.
        let rb = tx.remove_enlistment(e1);
        assert_eq!(tx.phase(), Phase::RollingBack);
        assert_eq!(
            rb,
            alloc::vec![NotifyAction {
                enlistment_id: e2,
                mask: TRANSACTION_NOTIFY_ROLLBACK
            }]
        );
        assert!(tx.rollback_complete(e2).unwrap().is_empty());
        assert_eq!(tx.phase(), Phase::RolledBack);
        // Removing already-finished or remaining enlistment is a no-op.
        assert!(tx.remove_enlistment(e2).is_empty());

        // Preparing: removing an already-Prepared peer while another is still Preparing.
        let mut tx2 = TransactionMachine::new();
        let p1 = tx2
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT)
            .unwrap();
        let p2 = tx2
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT)
            .unwrap();
        let _ = tx2.begin_commit().unwrap();
        assert!(tx2.prepare_complete(p1).unwrap().is_empty());
        // p1 is Prepared (not Preparing), so removing it leaves p2 Preparing.
        assert!(tx2.remove_enlistment(p1).is_empty());
        assert_eq!(tx2.phase(), Phase::Preparing);
        assert_eq!(tx2.prepare_complete(p2).unwrap().len(), 1);
        assert_eq!(tx2.phase(), Phase::Committing);

        // Committing with 2 enlistments: removing first keeps Committing, removing second commits.
        let mut tx3 = TransactionMachine::new();
        let c1 = tx3.enlist(TRANSACTION_NOTIFY_COMMIT).unwrap();
        let c2 = tx3.enlist(TRANSACTION_NOTIFY_COMMIT).unwrap();
        let _ = tx3.begin_commit().unwrap();
        assert_eq!(tx3.phase(), Phase::Committing);
        assert!(tx3.remove_enlistment(c1).is_empty());
        assert_eq!(tx3.phase(), Phase::Committing);
        assert!(tx3.remove_enlistment(c2).is_empty());
        assert_eq!(tx3.phase(), Phase::Committed);

        // RollingBack with 2 enlistments: removing first keeps RollingBack, removing second finishes.
        let mut tx4 = TransactionMachine::new();
        let r1 = tx4.enlist(TRANSACTION_NOTIFY_ROLLBACK).unwrap();
        let r2 = tx4.enlist(TRANSACTION_NOTIFY_ROLLBACK).unwrap();
        let _ = tx4.begin_rollback().unwrap();
        assert!(tx4.remove_enlistment(r1).is_empty());
        assert_eq!(tx4.phase(), Phase::RollingBack);
        assert!(tx4.remove_enlistment(r2).is_empty());
        assert_eq!(tx4.phase(), Phase::RolledBack);
    }

    #[test]
    fn fail_durability_aborts_prepared_tx_and_preserves_readonly() {
        let mut tx = TransactionMachine::new();
        let e1 = tx
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT)
            .unwrap();
        let e2 = tx
            .enlist(TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT)
            .unwrap();
        let _ = tx.begin_commit().unwrap();
        let _ = tx.read_only(e1).unwrap();
        let _ = tx.prepare_complete(e2).unwrap();
        assert_eq!(tx.phase(), Phase::Committing);
        tx.fail_durability(false);
        assert_eq!(tx.phase(), Phase::RolledBack);
        assert_eq!(tx.outcome(), Outcome::Aborted);
        assert!(tx.is_finished());
    }

    #[test]
    fn fail_durability_with_rollback_allows_rollback_complete() {
        let mut tx = TransactionMachine::new();
        let e1 = tx
            .enlist(
                TRANSACTION_NOTIFY_PREPARE
                    | TRANSACTION_NOTIFY_COMMIT
                    | TRANSACTION_NOTIFY_ROLLBACK,
            )
            .unwrap();
        let _ = tx.begin_commit().unwrap();
        let _ = tx.prepare_complete(e1).unwrap();
        assert_eq!(tx.phase(), Phase::Committing);
        tx.fail_durability(true);
        assert_eq!(tx.phase(), Phase::RollingBack);
        assert_eq!(tx.outcome(), Outcome::Aborted);
        assert!(!tx.is_finished());
        // Prepared RM receiving TRANSACTION_NOTIFY_ROLLBACK can now complete rollback cleanly (`TM-2`).
        assert!(tx.rollback_complete(e1).is_ok());
        assert_eq!(tx.phase(), Phase::RolledBack);
        assert!(tx.is_finished());
    }
}
