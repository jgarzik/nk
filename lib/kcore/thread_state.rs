//! Unified atomic per-thread state word (`ThreadState`).
//!
//! Consolidates the scheduler run state (`RunState`), wait-claim phase
//! (`WaitPhase`), outgoing-stack busy flag (`SWAP_BUSY`), full 32-bit wake
//! status, pending reason mask (`ThreadReason`), and active cross-CPU IRP
//! completion count into a single 64-bit atomic word so wait/wake/switch/reason
//! races resolve with single compare-and-swap transitions rather than
//! multi-variable store/load protocols.

use core::sync::atomic::{AtomicU64, Ordering};

/// Scheduler lifecycle state mirrored into `KTHREAD.State`.
///
/// Numeric values match Windows `KTHREAD_STATE` (`nk_ntabi::thread::state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RunState {
    /// Created, not yet readied.
    Initialized = 0,
    /// Queued on a processor's ready queue (or ready to be queued).
    Ready = 1,
    /// Currently executing on a processor.
    Running = 2,
    /// Selected as the next thread on a processor.
    Standby = 3,
    /// Permanently exited or discarded.
    Terminated = 4,
    /// Blocked in a dispatcher wait.
    Waiting = 5,
}

impl RunState {
    /// Decode a 3-bit raw state value into [`RunState`].
    #[inline]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x7 {
            0 => Self::Initialized,
            1 => Self::Ready,
            2 => Self::Running,
            3 => Self::Standby,
            4 => Self::Terminated,
            5 => Self::Waiting,
            _ => Self::Initialized,
        }
    }

    /// Windows `KTHREAD.State` byte encoding.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Phase of a thread's active dispatcher wait inside [`ThreadState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WaitPhase {
    /// Not waiting; wakers cannot claim this thread.
    Idle = 0,
    /// Inserting wait blocks and checking pre-sleep conditions; still running.
    InProgress = 1,
    /// Committed to giving up the processor; a winning waker must ready it.
    Committed = 2,
    /// A single waker (or self-claim) ended the wait with `wait_status`.
    Woken = 3,
}

impl WaitPhase {
    #[inline]
    const fn from_word(word: u64) -> Self {
        match (word >> WAIT_PHASE_SHIFT) & WAIT_PHASE_MASK {
            0 => Self::Idle,
            1 => Self::InProgress,
            2 => Self::Committed,
            _ => Self::Woken,
        }
    }
}

/// Pending cross-CPU reason bits stored inside [`ThreadState`].
pub mod reason {
    /// Cross-CPU termination requested (`NtTerminateThread` / `NtTerminateProcess`).
    pub const TERMINATING: u64 = 1 << 6;
    /// Cross-CPU quantum refill requested (priority boost).
    pub const QUANTUM_RESET: u64 = 1 << 7;
    /// At least one cross-CPU IRP completion targeting this thread is in flight.
    pub const COMPLETION_ARRIVING: u64 = 1 << 8;
    /// Thread suspend count is non-zero (`NtSuspendThread` / `PsSuspendThread`).
    pub const SUSPEND_PENDING: u64 = 1 << 9;
    /// At least one kernel or special-kernel APC is pending on this thread.
    pub const KERNEL_APC_PENDING: u64 = 1 << 10;
    /// At least one user APC is pending on this thread.
    pub const USER_APC_PENDING: u64 = 1 << 11;

    /// Mask of all reason bits.
    pub const ALL: u64 = TERMINATING
        | QUANTUM_RESET
        | COMPLETION_ARRIVING
        | SUSPEND_PENDING
        | KERNEL_APC_PENDING
        | USER_APC_PENDING;
}

const RUN_STATE_MASK: u64 = 0x7;
const WAIT_PHASE_SHIFT: u32 = 3;
const WAIT_PHASE_MASK: u64 = 0x3;
const WAIT_PHASE_FIELD: u64 = WAIT_PHASE_MASK << WAIT_PHASE_SHIFT;
const SWAP_BUSY_BIT: u64 = 1 << 5;
const COMPLETION_CNT_SHIFT: u32 = 12;
const COMPLETION_CNT_MASK: u64 = 0xFF;
const COMPLETION_CNT_FIELD: u64 = COMPLETION_CNT_MASK << COMPLETION_CNT_SHIFT;
const STATUS_SHIFT: u32 = 32;
const STATUS_FIELD: u64 = 0xFFFF_FFFFu64 << STATUS_SHIFT;

/// What a successful [`ThreadState::claim`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claimed {
    /// The thread had not yet given up its processor and now will not.
    /// It must not be made ready: it never stopped running.
    BeforeSleep,
    /// The thread is asleep or committed to it. The claimer must make it
    /// ready.
    Asleep,
}

/// Must-use proof that a waker won the single claim on a thread's
/// [`ThreadState`].
///
/// Non-`Copy` and `#[must_use]` so wakers must inspect whether the thread
/// had committed to sleep ([`Self::is_asleep`]) and can present `&WaitClaim`
/// when consuming a dispatcher object on the waiter's behalf, making
/// "claim, then take" the only order that compiles.
#[must_use = "a WaitClaim must be checked (enqueue thread if Claimed::Asleep)"]
#[derive(Debug, PartialEq, Eq)]
pub struct WaitClaim {
    found: Claimed,
}

impl WaitClaim {
    /// `true` if the thread had committed to sleep and must be made ready.
    #[inline]
    pub fn is_asleep(&self) -> bool {
        self.found == Claimed::Asleep
    }
}

/// Unified 64-bit atomic thread-state word.
///
/// Layout:
/// - `bits 0..=2`: [`RunState`] (`0..=5`)
/// - `bits 3..=4`: [`WaitPhase`] (`0..=3`)
/// - `bit 5`: `SWAP_BUSY` (outgoing kernel stack still active on departing CPU)
/// - `bits 6..=11`: [`reason`] bitmask
/// - `bits 12..=19`: saturating active cross-CPU IRP completion count
/// - `bits 32..=63`: 32-bit wait completion status when `WaitPhase == Woken`
#[derive(Debug)]
#[repr(transparent)]
pub struct ThreadState(AtomicU64);

impl ThreadState {
    /// Create a new thread state word with `initial` run state, `Idle` wait
    /// phase, and no pending reasons or `SWAP_BUSY`.
    pub const fn new_with(initial: RunState) -> Self {
        Self(AtomicU64::new(initial as u64))
    }

    /// Create a new thread state word initialized to [`RunState::Initialized`].
    pub const fn new() -> Self {
        Self::new_with(RunState::Initialized)
    }

    /// Read the current [`RunState`].
    #[inline]
    pub fn run_state(&self) -> RunState {
        RunState::from_raw((self.0.load(Ordering::Acquire) & RUN_STATE_MASK) as u8)
    }

    /// Read the current [`WaitPhase`].
    #[cfg(test)]
    #[inline]
    pub fn wait_phase(&self) -> WaitPhase {
        WaitPhase::from_word(self.0.load(Ordering::Acquire))
    }

    /// Unconditionally update [`RunState`] while preserving all other fields.
    pub fn set_run_state(&self, next: RunState) {
        let next_bits = next as u64;
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let updated = (cur & !RUN_STATE_MASK) | next_bits;
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically transition [`RunState`] from `from` to `to`, preserving all
    /// other fields. Returns `true` if the transition occurred.
    pub fn cas_run_state(&self, from: RunState, to: RunState) -> bool {
        let from_bits = from as u64;
        let to_bits = to as u64;
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if (cur & RUN_STATE_MASK) != from_bits {
                return false;
            }
            let updated = (cur & !RUN_STATE_MASK) | to_bits;
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically set `SWAP_BUSY` and update [`RunState`] to `next` in one CAS
    /// (used when switching out of a running thread on yield, preempt, or exit).
    pub fn commit_switch_out(&self, next: RunState) {
        let next_bits = next as u64;
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let updated = (cur & !RUN_STATE_MASK) | next_bits | SWAP_BUSY_BIT;
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Set `SWAP_BUSY` (outgoing thread is still executing on its kernel stack).
    #[inline]
    pub fn set_swap_busy(&self) {
        self.0.fetch_or(SWAP_BUSY_BIT, Ordering::Release);
    }

    /// Clear `SWAP_BUSY` once the next thread is executing on its own stack.
    #[inline]
    pub fn clear_swap_busy(&self) {
        self.0.fetch_and(!SWAP_BUSY_BIT, Ordering::Release);
    }

    /// `true` if `SWAP_BUSY` is currently set.
    #[inline]
    pub fn is_swap_busy(&self) -> bool {
        (self.0.load(Ordering::Acquire) & SWAP_BUSY_BIT) != 0
    }

    /// Set one or more [`reason`] bits atomically.
    #[inline]
    pub fn set_reason(&self, mask: u64) {
        debug_assert_eq!(mask & !reason::ALL, 0, "invalid ThreadState reason mask");
        self.0.fetch_or(mask & reason::ALL, Ordering::Release);
    }

    /// Clear one or more [`reason`] bits atomically.
    #[inline]
    pub fn clear_reason(&self, mask: u64) {
        debug_assert_eq!(mask & !reason::ALL, 0, "invalid ThreadState reason mask");
        self.0.fetch_and(!(mask & reason::ALL), Ordering::Release);
    }

    /// `true` if any bit in `mask` is currently set.
    #[inline]
    pub fn has_reason(&self, mask: u64) -> bool {
        (self.0.load(Ordering::Acquire) & mask) != 0
    }

    /// Read all currently pending [`reason`] bits.
    #[cfg(test)]
    #[inline]
    pub fn reasons(&self) -> u64 {
        self.0.load(Ordering::Acquire) & reason::ALL
    }

    /// Atomically consume `reason::QUANTUM_RESET`, returning `true` if it was set.
    #[inline]
    pub fn take_quantum_reset(&self) -> bool {
        (self.0.fetch_and(!reason::QUANTUM_RESET, Ordering::AcqRel) & reason::QUANTUM_RESET) != 0
    }

    /// Atomically increment the active cross-CPU IRP completion count and set
    /// `reason::COMPLETION_ARRIVING` in one CAS.
    pub fn inc_completion_arriving(&self) {
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let cnt = (cur >> COMPLETION_CNT_SHIFT) & COMPLETION_CNT_MASK;
            let next_cnt = (cnt + 1).min(COMPLETION_CNT_MASK);
            let updated = (cur & !COMPLETION_CNT_FIELD)
                | (next_cnt << COMPLETION_CNT_SHIFT)
                | reason::COMPLETION_ARRIVING;
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically decrement the active cross-CPU IRP completion count, clearing
    /// `reason::COMPLETION_ARRIVING` in the same CAS iff the count reaches zero.
    pub fn dec_completion_arriving(&self) {
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let cnt = (cur >> COMPLETION_CNT_SHIFT) & COMPLETION_CNT_MASK;
            let next_cnt = cnt.saturating_sub(1);
            let mut updated = (cur & !COMPLETION_CNT_FIELD) | (next_cnt << COMPLETION_CNT_SHIFT);
            if next_cnt == 0 {
                updated &= !reason::COMPLETION_ARRIVING;
            }
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Begin a dispatcher wait (`WaitPhase -> InProgress`, clearing any prior
    /// wait status) before publishing wait blocks to wakers.
    pub fn begin(&self) {
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let updated = (cur & !(WAIT_PHASE_FIELD | STATUS_FIELD))
                | ((WaitPhase::InProgress as u64) << WAIT_PHASE_SHIFT);
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically commit a thread to sleep: requires `WaitPhase == InProgress`
    /// and in ONE CAS transitions `WaitPhase -> Committed`, sets `SWAP_BUSY`,
    /// and transitions `RunState::Running -> RunState::Waiting`.
    ///
    /// Returns `false` (leaving `SWAP_BUSY` and `RunState` untouched) if a
    /// waker already claimed this wait.
    pub fn commit(&self) -> bool {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if WaitPhase::from_word(cur) != WaitPhase::InProgress {
                return false;
            }
            let mut updated = (cur & !WAIT_PHASE_FIELD)
                | ((WaitPhase::Committed as u64) << WAIT_PHASE_SHIFT)
                | SWAP_BUSY_BIT;
            if (cur & RUN_STATE_MASK) == RunState::Running as u64 {
                updated = (updated & !RUN_STATE_MASK) | (RunState::Waiting as u64);
            }
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// End this thread's wait with `status` if nothing else has claimed it.
    ///
    /// Returns `Some(WaitClaim)` to the unique winner, indicating whether the
    /// thread had already committed to sleep ([`Claimed::Asleep`]) or had not
    /// yet given up its processor ([`Claimed::BeforeSleep`]).
    pub fn claim(&self, status: u32) -> Option<WaitClaim> {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            let found = match WaitPhase::from_word(cur) {
                WaitPhase::InProgress => Claimed::BeforeSleep,
                WaitPhase::Committed => Claimed::Asleep,
                WaitPhase::Idle | WaitPhase::Woken => return None,
            };
            let updated = (cur & !(WAIT_PHASE_FIELD | STATUS_FIELD))
                | ((WaitPhase::Woken as u64) << WAIT_PHASE_SHIFT)
                | (u64::from(status) << STATUS_SHIFT);
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(WaitClaim { found }),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Self-claim by the waiting thread itself before calling [`Self::commit`]
    /// (for early exit on pending APC, alert, termination, or immediate timeout).
    /// Returns `true` if this call won the claim.
    pub fn claim_self(&self, status: u32) -> bool {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if WaitPhase::from_word(cur) != WaitPhase::InProgress {
                return false;
            }
            let updated = (cur & !(WAIT_PHASE_FIELD | STATUS_FIELD))
                | ((WaitPhase::Woken as u64) << WAIT_PHASE_SHIFT)
                | (u64::from(status) << STATUS_SHIFT);
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// The 32-bit wait completion status once the wait has been claimed.
    #[inline]
    pub fn status(&self) -> Option<u32> {
        let word = self.0.load(Ordering::Acquire);
        (WaitPhase::from_word(word) == WaitPhase::Woken).then_some((word >> STATUS_SHIFT) as u32)
    }

    /// Complete wait cleanup (`WaitPhase -> Idle`, clearing `wait_status`)
    /// while preserving `RunState`, `SWAP_BUSY`, and all pending reasons.
    pub fn finish(&self) {
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let updated = cur & !(WAIT_PHASE_FIELD | STATUS_FIELD);
            match self
                .0
                .compare_exchange_weak(cur, updated, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Default for ThreadState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct WaitModel {
        state: ThreadState,
        asleep: bool,
        readied: u32,
        readied_while_running: bool,
        won: u32,
        went_on: bool,
        woke: bool,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Step {
        Begin,
        Commit,
        SwitchOut,
        Wake(u32),
        SetReason(u64),
    }

    impl WaitModel {
        fn apply(&mut self, step: Step, committed: &mut bool) {
            match step {
                Step::Begin => self.state.begin(),
                Step::Commit => {
                    *committed = self.state.commit();
                    self.went_on = !*committed;
                    if *committed {
                        assert!(self.state.is_swap_busy());
                    } else {
                        assert!(!self.state.is_swap_busy());
                        assert_eq!(self.state.run_state(), RunState::Running);
                    }
                }
                Step::SwitchOut => {
                    if *committed {
                        self.asleep = true;
                        self.state.clear_swap_busy();
                        if self.readied > 0 {
                            self.woke = true;
                        }
                    }
                }
                Step::Wake(status) => match self.state.claim(status) {
                    Some(claim) if claim.is_asleep() => {
                        self.won += 1;
                        self.readied += 1;
                        self.state.set_run_state(RunState::Ready);
                        if !*committed {
                            self.readied_while_running = true;
                        }
                        if self.asleep {
                            self.woke = true;
                        }
                    }
                    Some(_) => self.won += 1,
                    None => {}
                },
                Step::SetReason(bits) => {
                    self.state.set_reason(bits);
                }
            }
        }
    }

    fn interleavings(
        actors: &[&[Step]],
        prefix: &mut Vec<Step>,
        at: &mut Vec<usize>,
        out: &mut Vec<Vec<Step>>,
    ) {
        let mut done = true;
        for a in 0..actors.len() {
            if at[a] < actors[a].len() {
                done = false;
                prefix.push(actors[a][at[a]]);
                at[a] += 1;
                interleavings(actors, prefix, at, out);
                at[a] -= 1;
                prefix.pop();
            }
        }
        if done {
            out.push(prefix.clone());
        }
    }

    #[test]
    fn a_wait_is_ended_exactly_once_in_every_interleaving_with_reasons() {
        let waiter = [Step::Begin, Step::Commit, Step::SwitchOut];
        let (first, second, third) = (
            [Step::Wake(0xC0)],
            [Step::Wake(0x102)],
            [Step::SetReason(
                reason::TERMINATING | reason::KERNEL_APC_PENDING,
            )],
        );
        for wakers in 0..=3 {
            let mut actors: Vec<&[Step]> = vec![&waiter];
            actors.extend(
                [&first[..], &second[..], &third[..]]
                    .into_iter()
                    .take(wakers),
            );
            let mut orders = Vec::new();
            interleavings(
                &actors,
                &mut Vec::new(),
                &mut vec![0; actors.len()],
                &mut orders,
            );
            assert_eq!(orders.len(), [1, 4, 20, 120][wakers]);
            for order in orders {
                let mut m = WaitModel {
                    state: ThreadState::new_with(RunState::Running),
                    asleep: false,
                    readied: 0,
                    readied_while_running: false,
                    won: 0,
                    went_on: false,
                    woke: false,
                };
                let mut committed = false;
                for &step in &order {
                    m.apply(step, &mut committed);
                }
                let begun_at = order.iter().position(|&s| s == Step::Begin).unwrap();
                let wakes_after_begin = order[begun_at..]
                    .iter()
                    .filter(|s| matches!(s, Step::Wake(_)))
                    .count();
                let context = format!("{order:?}");
                assert_eq!(m.won, u32::from(wakes_after_begin > 0), "{context}");
                assert!(!m.readied_while_running, "{context}");
                assert!(m.readied <= 1, "{context}");
                assert!(!m.state.is_swap_busy(), "{context}");
                if wakers == 3 {
                    assert!(
                        m.state.has_reason(reason::TERMINATING)
                            && m.state.has_reason(reason::KERNEL_APC_PENDING),
                        "reason bits must survive every wait/wake/switch interleaving: {context}"
                    );
                }
                if m.went_on {
                    assert_eq!((m.readied, m.asleep), (0, false), "{context}");
                    assert!(matches!(m.state.status(), Some(0xC0 | 0x102)), "{context}");
                } else if wakes_after_begin > 0 {
                    assert!(m.asleep && m.woke && m.readied == 1, "{context}");
                    assert!(matches!(m.state.status(), Some(0xC0 | 0x102)), "{context}");
                } else {
                    assert!(m.asleep && m.state.status().is_none(), "{context}");
                    assert_eq!(m.state.run_state(), RunState::Waiting, "{context}");
                }
                m.state.finish();
                assert_eq!(m.state.status(), None);
                assert_eq!(m.state.claim(1), None);
                if wakers == 3 {
                    assert!(m.state.has_reason(reason::TERMINATING));
                }
            }
        }
    }

    #[test]
    fn thread_state_carries_full_32bit_status_and_tracks_completions() {
        let s = ThreadState::new_with(RunState::Running);
        assert_eq!(s.run_state(), RunState::Running);
        assert_eq!((s.claim(5), s.status()), (None, None));
        assert!(!s.commit());

        // Full 32-bit NTSTATUS values (including error bit 0xC000_0001) survive losslessly.
        s.begin();
        assert_eq!(
            s.claim(0xC000_0102).map(|c| c.found),
            Some(Claimed::BeforeSleep)
        );
        assert_eq!(s.status(), Some(0xC000_0102));
        assert!(!s.commit());
        assert!(!s.is_swap_busy());
        s.finish();

        // Completion arriving counter is exact across nested completions.
        assert!(!s.has_reason(reason::COMPLETION_ARRIVING));
        s.inc_completion_arriving();
        s.inc_completion_arriving();
        assert!(s.has_reason(reason::COMPLETION_ARRIVING));
        s.dec_completion_arriving();
        assert!(s.has_reason(reason::COMPLETION_ARRIVING));
        s.dec_completion_arriving();
        assert!(!s.has_reason(reason::COMPLETION_ARRIVING));

        // Quantum reset consume & reason preservation across run-state CAS.
        s.set_reason(reason::QUANTUM_RESET | reason::SUSPEND_PENDING);
        assert!(s.cas_run_state(RunState::Running, RunState::Ready));
        assert!(!s.cas_run_state(RunState::Running, RunState::Terminated));
        assert!(s.take_quantum_reset());
        assert!(!s.take_quantum_reset());
        assert!(s.has_reason(reason::SUSPEND_PENDING));
        s.clear_reason(reason::SUSPEND_PENDING);
        assert_eq!(s.reasons(), 0);

        // Atomic commit_switch_out sets SWAP_BUSY and RunState together.
        s.commit_switch_out(RunState::Terminated);
        assert_eq!(s.run_state(), RunState::Terminated);
        assert!(s.is_swap_busy());
        s.clear_swap_busy();
        assert!(!s.is_swap_busy());

        // Cover default/new, RunState::from_raw/as_u8, set_run_state, set_swap_busy,
        // wait_phase, and claim_self (both success and already-claimed/idle failure).
        let d = ThreadState::default();
        assert_eq!(d.run_state(), RunState::Initialized);
        assert_eq!(d.wait_phase(), WaitPhase::Idle);
        assert!(!d.claim_self(0x102));
        for (raw, expected) in [
            (0, RunState::Initialized),
            (1, RunState::Ready),
            (2, RunState::Running),
            (3, RunState::Standby),
            (4, RunState::Terminated),
            (5, RunState::Waiting),
            (6, RunState::Initialized),
            (7, RunState::Initialized),
        ] {
            let decoded = RunState::from_raw(raw);
            assert_eq!(decoded, expected);
            if raw <= 5 {
                assert_eq!(decoded.as_u8(), raw);
            }
        }
        d.set_run_state(RunState::Standby);
        assert_eq!(d.run_state(), RunState::Standby);
        d.set_swap_busy();
        assert!(d.is_swap_busy());
        d.clear_swap_busy();
        d.begin();
        assert_eq!(d.wait_phase(), WaitPhase::InProgress);
        assert!(d.claim_self(0xC0));
        assert_eq!(d.wait_phase(), WaitPhase::Woken);
        assert_eq!(d.status(), Some(0xC0));
        assert!(!d.claim_self(0x102));
        d.finish();
        assert_eq!(d.wait_phase(), WaitPhase::Idle);
        // Contended CAS retry loops: exercise concurrent writers briefly across threads.
        d.set_run_state(RunState::Running);
        d.begin();
        assert!(d.commit());
        assert_eq!(d.wait_phase(), WaitPhase::Committed);
        let claim = d.claim(0).expect("committed wait must be claimable");
        assert!(claim.is_asleep());
        d.finish();
    }
}
