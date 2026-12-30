//! Pure Plug and Play device-node lifecycle state machine.
//!
//! Encodes the legal state transitions of a device node (`New` -> `Identified`
//! -> `Stacked` -> `Started` -> `Failed` / `SurpriseRemoved` / `RemovePending`)
//! and derives the deferred-removal counter delta from every transition so
//! `SURPRISE_PENDING` can never drift or leak on illegal or concurrent removal
//! requests.

/// How far a device node has progressed through PnP enumeration and teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Reported by its bus; nothing has been asked of it.
    New,
    /// Its identifiers are known and its key exists; its drivers have
    /// not been added.
    Identified,
    /// Its drivers have attached their devices.
    Stacked,
    /// Started.
    Started,
    /// `IRP_MN_QUERY_STOP_DEVICE` succeeded; awaiting `IRP_MN_STOP_DEVICE` or
    /// `IRP_MN_CANCEL_STOP_DEVICE` during dynamic resource rebalance.
    QueryStopped,
    /// `IRP_MN_STOP_DEVICE` succeeded; hardware resources released, awaiting
    /// `IRP_MN_START_DEVICE` with rebalanced resources or teardown.
    Stopped,
    /// Surprise-removed (`IRP_MN_SURPRISE_REMOVAL` delivered); awaiting
    /// closure of open file handles in its subtree before `IRP_MN_REMOVE_DEVICE`.
    SurpriseRemoved,
    /// Orderly removal requested while a descendant or handle is deferred;
    /// interfaces are disabled and `IRP_MN_REMOVE_DEVICE` runs once drained.
    RemovePending,
    /// Not started, and not to be tried again until retried (`problem` says why).
    Failed,
}

impl State {
    /// True if this node is in a deferred-removal state counted by the
    /// deferred-removal pending counter (`SurpriseRemoved` or `RemovePending`).
    #[inline]
    pub const fn is_deferred_removal(self) -> bool {
        matches!(self, Self::SurpriseRemoved | Self::RemovePending)
    }

    /// True if this node has an active device stack that must be torn down by
    /// `CM_Query_And_Remove_SubTree` (`Started`, `Stacked`, or `Stopped`).
    #[inline]
    pub const fn needs_query_remove_teardown(self) -> bool {
        matches!(self, Self::Started | Self::Stacked | Self::Stopped)
    }

    /// True if this node is in a stop/rebalance transition (`QueryStopped` or `Stopped`).
    #[inline]
    pub const fn is_stopping_or_stopped(self) -> bool {
        matches!(self, Self::QueryStopped | Self::Stopped)
    }
}

/// An event driving a device node's lifecycle [`Machine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Identifiers and boot configuration have been queried (`New -> Identified`).
    Identified,
    /// Function/filter drivers attached (or raw device accepted) (`Identified -> Stacked`).
    DriversStacked,
    /// Device started (normal `Stacked -> Started` or driver-reported `Identified -> Started`).
    Started,
    /// `IRP_MN_QUERY_STOP_DEVICE` succeeded (`Started -> QueryStopped`).
    QueryStop,
    /// `IRP_MN_CANCEL_STOP_DEVICE` rolled back a pending stop (`QueryStopped -> Started`).
    CancelStop,
    /// `IRP_MN_STOP_DEVICE` stopped the device for resource rebalance (`QueryStopped -> Stopped`).
    Stop,
    /// `IRP_MN_START_DEVICE` restarted a stopped device (`Stopped -> Started`).
    Restarted,
    /// Start/install failed (`New | Identified | Stacked | Started | QueryStopped | Stopped -> Failed`).
    Fail,
    /// Retry installation or restart after failure (`Failed -> Identified`).
    RetryInstall,
    /// Orderly `PiCMQueryRemove` / `CM_Query_And_Remove_SubTree` completed
    /// (`New | Identified | Stacked | Started | Failed -> Failed`).
    /// Refused for `SurpriseRemoved` / `RemovePending` so pending removals are
    /// never clobbered or leaked.
    QueryRemoveComplete,
    /// Phase 1 of surprise removal (`* -> SurpriseRemoved`).
    SurpriseRemove,
    /// Orderly removal deferred because children or open handles remain
    /// (`* -> RemovePending`, or idempotent when already deferred).
    DeferRemove,
    /// Final removal out of the PnP tree (`IRP_MN_REMOVE_DEVICE` finished).
    FinishRemove,
}

/// Why a lifecycle transition was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The event is illegal in the node's current state.
    InvalidTransition { from: State, event: Event },
}

/// Actions derived from a legal lifecycle transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    /// State before the transition.
    pub from: State,
    /// State after the transition.
    pub to: State,
    /// Signed delta (`-1`, `0`, or `+1`) to apply to the deferred-removal counter.
    pub pending_delta: i8,
    /// True if `SurpriseRemove` must mark remove-pending / disable interfaces /
    /// forget dependencies (false when already in `RemovePending` or `SurpriseRemoved`).
    pub enter_remove_pending: bool,
    /// True if `SurpriseRemove` must deliver `IRP_MN_SURPRISE_REMOVAL` and
    /// release assigned hardware resources (only when `from == State::Started`).
    pub send_surprise_irp: bool,
    /// True if `FinishRemove` must deliver `GUID_TARGET_DEVICE_REMOVE_COMPLETE`
    /// (false when `SurpriseRemove` already delivered it).
    pub send_target_notify: bool,
}

/// Per-node lifecycle state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    state: State,
}

impl Machine {
    /// Freshly enumerated device node (`State::New`).
    #[inline]
    pub const fn new() -> Self {
        Self { state: State::New }
    }

    /// Root device node, born already `State::Started`.
    #[inline]
    pub const fn started() -> Self {
        Self {
            state: State::Started,
        }
    }

    /// Current lifecycle state.
    #[inline]
    pub const fn state(self) -> State {
        self.state
    }

    /// Apply `event` to this node's lifecycle, returning the derived actions or
    /// [`Refused`] if the transition is illegal.
    pub fn on(&mut self, event: Event) -> Result<Transition, Refused> {
        let from = self.state;
        let refused = || Err(Refused::InvalidTransition { from, event });

        let (to, enter_remove_pending, send_surprise_irp, send_target_notify, force_delta) =
            match event {
                Event::Identified => match from {
                    State::New => (State::Identified, false, false, false, None),
                    _ => return refused(),
                },
                Event::DriversStacked => match from {
                    State::Identified => (State::Stacked, false, false, false, None),
                    _ => return refused(),
                },
                Event::Started => match from {
                    State::Stacked | State::Identified => {
                        (State::Started, false, false, false, None)
                    }
                    _ => return refused(),
                },
                Event::QueryStop => match from {
                    State::Started => (State::QueryStopped, false, false, false, None),
                    _ => return refused(),
                },
                Event::CancelStop => match from {
                    State::QueryStopped => (State::Started, false, false, false, None),
                    _ => return refused(),
                },
                Event::Stop => match from {
                    State::QueryStopped => (State::Stopped, false, false, false, None),
                    _ => return refused(),
                },
                Event::Restarted => match from {
                    State::Stopped => (State::Started, false, false, false, None),
                    _ => return refused(),
                },
                Event::Fail => match from {
                    State::New
                    | State::Identified
                    | State::Stacked
                    | State::Started
                    | State::QueryStopped
                    | State::Stopped => (State::Failed, false, false, false, None),
                    State::Failed => (State::Failed, false, false, false, None),
                    State::SurpriseRemoved | State::RemovePending => return refused(),
                },
                Event::RetryInstall => match from {
                    State::Failed => (State::Identified, false, false, false, None),
                    _ => return refused(),
                },
                Event::QueryRemoveComplete => match from {
                    State::New
                    | State::Identified
                    | State::Stacked
                    | State::Started
                    | State::Stopped
                    | State::Failed => (State::Failed, false, false, false, None),
                    State::SurpriseRemoved | State::RemovePending | State::QueryStopped => {
                        return refused();
                    }
                },
                Event::SurpriseRemove => match from {
                    State::SurpriseRemoved => (State::SurpriseRemoved, false, false, false, None),
                    State::RemovePending => (State::SurpriseRemoved, false, false, false, None),
                    State::Started | State::QueryStopped | State::Stopped => {
                        (State::SurpriseRemoved, true, true, false, None)
                    }
                    State::New | State::Identified | State::Stacked | State::Failed => {
                        (State::SurpriseRemoved, true, false, false, None)
                    }
                },
                Event::DeferRemove => match from {
                    State::SurpriseRemoved | State::RemovePending => {
                        (from, false, false, false, None)
                    }
                    State::New
                    | State::Identified
                    | State::Stacked
                    | State::Started
                    | State::QueryStopped
                    | State::Stopped
                    | State::Failed => (State::RemovePending, true, false, false, None),
                },
                Event::FinishRemove => {
                    let delta = if from.is_deferred_removal() { -1 } else { 0 };
                    let send_notify = from != State::SurpriseRemoved;
                    (State::Failed, false, false, send_notify, Some(delta))
                }
            };

        self.state = to;
        let pending_delta = match force_delta {
            Some(d) => d,
            None => match (from.is_deferred_removal(), to.is_deferred_removal()) {
                (false, true) => 1,
                (true, false) => -1,
                _ => 0,
            },
        };
        Ok(Transition {
            from,
            to,
            pending_delta,
            enter_remove_pending,
            send_surprise_irp,
            send_target_notify,
        })
    }
}

impl Default for Machine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_startup_and_retry_lifecycle() {
        let mut m = Machine::new();
        assert_eq!(m.state(), State::New);
        assert_eq!(m.on(Event::Identified).unwrap().to, State::Identified);
        assert_eq!(m.on(Event::DriversStacked).unwrap().to, State::Stacked);
        assert_eq!(m.on(Event::Started).unwrap().to, State::Started);
        assert_eq!(m.on(Event::Fail).unwrap().to, State::Failed);
        assert_eq!(m.on(Event::RetryInstall).unwrap().to, State::Identified);
        // Reported device skips Stacked and goes straight to Started.
        assert_eq!(m.on(Event::Started).unwrap().to, State::Started);
    }

    #[test]
    fn query_remove_refuses_deferred_removal_so_pending_counter_never_leaks() {
        let mut pending: isize = 0;

        // Surprise-removed node must refuse QueryRemoveComplete and Fail.
        let mut surprise = Machine::started();
        let t = surprise.on(Event::SurpriseRemove).unwrap();
        pending += isize::from(t.pending_delta);
        assert_eq!(pending, 1);
        assert!(t.enter_remove_pending);
        assert!(t.send_surprise_irp);
        assert!(surprise.on(Event::QueryRemoveComplete).is_err());
        assert!(surprise.on(Event::Fail).is_err());
        assert_eq!(surprise.state(), State::SurpriseRemoved);

        // Repeat surprise removal is idempotent and does not double-count.
        let t2 = surprise.on(Event::SurpriseRemove).unwrap();
        pending += isize::from(t2.pending_delta);
        assert_eq!(pending, 1);
        assert!(!t2.enter_remove_pending);
        assert!(!t2.send_surprise_irp);

        // Final removal balances pending back to 0 and suppresses duplicate target notify.
        let tf = surprise.on(Event::FinishRemove).unwrap();
        pending += isize::from(tf.pending_delta);
        assert_eq!(pending, 0);
        assert!(!tf.send_target_notify);

        // RemovePending node also refuses QueryRemoveComplete.
        let mut deferred = Machine::started();
        let td = deferred.on(Event::DeferRemove).unwrap();
        pending += isize::from(td.pending_delta);
        assert_eq!(pending, 1);
        assert!(td.enter_remove_pending);
        assert!(deferred.on(Event::QueryRemoveComplete).is_err());
        assert_eq!(deferred.state(), State::RemovePending);

        // Escalating RemovePending -> SurpriseRemoved does not double-count.
        let te = deferred.on(Event::SurpriseRemove).unwrap();
        pending += isize::from(te.pending_delta);
        assert_eq!(pending, 1);
        assert!(!te.enter_remove_pending);
        assert!(!te.send_surprise_irp);

        let tf2 = deferred.on(Event::FinishRemove).unwrap();
        pending += isize::from(tf2.pending_delta);
        assert_eq!(pending, 0);
    }

    #[test]
    fn stacked_and_started_both_require_query_remove_teardown() {
        assert!(State::Started.needs_query_remove_teardown());
        assert!(State::Stacked.needs_query_remove_teardown());
        assert!(!State::New.needs_query_remove_teardown());
        assert!(!State::Identified.needs_query_remove_teardown());
        assert!(!State::Failed.needs_query_remove_teardown());
        assert!(!State::SurpriseRemoved.needs_query_remove_teardown());
        assert!(!State::RemovePending.needs_query_remove_teardown());

        let mut stacked = Machine::new();
        stacked.on(Event::Identified).unwrap();
        stacked.on(Event::DriversStacked).unwrap();
        let t = stacked.on(Event::QueryRemoveComplete).unwrap();
        assert_eq!(t.to, State::Failed);
        assert_eq!(t.pending_delta, 0);
    }

    #[test]
    fn orderly_finish_remove_delivers_target_notify_and_keeps_counter_zero() {
        let mut started = Machine::started();
        let t = started.on(Event::FinishRemove).unwrap();
        assert_eq!(t.pending_delta, 0);
        assert!(t.send_target_notify);
    }

    #[test]
    fn stop_rebalance_lifecycle_transitions_and_guards() {
        let mut m = Machine::started();

        // CancelStop / Stop / Restarted are refused from Started.
        assert!(m.on(Event::CancelStop).is_err());
        assert!(m.on(Event::Stop).is_err());
        assert!(m.on(Event::Restarted).is_err());

        // Started -> QueryStopped -> Started (veto rollback).
        let tq = m.on(Event::QueryStop).unwrap();
        assert_eq!(tq.to, State::QueryStopped);
        assert_eq!(tq.pending_delta, 0);
        assert!(m.state().is_stopping_or_stopped());
        assert!(m.on(Event::QueryRemoveComplete).is_err());
        assert!(m.on(Event::Restarted).is_err());

        let tc = m.on(Event::CancelStop).unwrap();
        assert_eq!(tc.to, State::Started);
        assert!(!m.state().is_stopping_or_stopped());

        // Started -> QueryStopped -> Stopped -> Started (commit & restart).
        assert_eq!(m.on(Event::QueryStop).unwrap().to, State::QueryStopped);
        assert_eq!(m.on(Event::Stop).unwrap().to, State::Stopped);
        assert!(m.state().is_stopping_or_stopped());
        assert!(m.state().needs_query_remove_teardown());
        assert!(m.on(Event::CancelStop).is_err());
        assert_eq!(m.on(Event::Restarted).unwrap().to, State::Started);

        // Post-stop restart failure transitions Stopped -> Failed cleanly.
        assert_eq!(m.on(Event::QueryStop).unwrap().to, State::QueryStopped);
        assert_eq!(m.on(Event::Stop).unwrap().to, State::Stopped);
        assert_eq!(m.on(Event::Fail).unwrap().to, State::Failed);

        // Deferred removal refuses QueryStop.
        let mut sr = Machine::started();
        sr.on(Event::SurpriseRemove).unwrap();
        assert!(sr.on(Event::QueryStop).is_err());

        // Default, refused forward transitions, idempotent DeferRemove, and SurpriseRemove from New.
        let mut fresh = Machine::default();
        assert_eq!(fresh.state(), State::New);
        assert!(fresh.on(Event::DriversStacked).is_err());
        assert!(fresh.on(Event::Started).is_err());
        assert!(fresh.on(Event::RetryInstall).is_err());
        assert_eq!(fresh.on(Event::Fail).unwrap().to, State::Failed);
        assert_eq!(fresh.on(Event::Fail).unwrap().to, State::Failed);
        assert!(fresh.on(Event::Identified).is_err());
        let ts = fresh.on(Event::SurpriseRemove).unwrap();
        assert!(ts.enter_remove_pending);
        assert!(!ts.send_surprise_irp);
        let td = fresh.on(Event::DeferRemove).unwrap();
        assert_eq!(td.to, State::SurpriseRemoved);
        assert_eq!(td.pending_delta, 0);
    }
}
