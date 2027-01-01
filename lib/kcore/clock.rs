//! Dynamic clock tick and timer resolution policy (`NtSetTimerResolution`,
//! `ExSetTimerResolution`, high-resolution `ExSetTimer`, and bounded tickless
//! idle).
//!
//! Pure logic with `#![deny(unsafe_code)]`; hardware one-shot timer programming
//! lives in `kernel/arch/{x86_64,aarch64}/clock.rs` and `kernel/kcore/time.rs`.

/// Default and longest supported system clock tick (15.625 ms in 100 ns units,
/// matching Windows 10's 64 Hz default `TIME_INCREMENT`).
pub const MAX_TIMER_RESOLUTION: u32 = 156_250;

/// Finest supported system timer resolution (0.5 ms in 100 ns units, matching
/// Windows 10's standard 5,000-unit minimum resolution).
pub const MIN_TIMER_RESOLUTION: u32 = 5_000;

/// Upper bound on a single tickless idle one-shot interval (100 ms in 100 ns
/// units), keeping `KUSER_SHARED_DATA`, DPC watchdogs, and anti-starvation
/// bounded while suppressing most idle clock interrupts.
pub const MAX_IDLE_TICK_100NS: u64 = 1_000_000;

/// Lower bound on any programmed one-shot hardware timer delta (100 µs in
/// 100 ns units) so overdue or back-to-back deadlines cannot livelock the ISR.
pub const MIN_DEADLINE_100NS: u64 = 1_000;

/// Distinct active resolution levels tracked simultaneously.
const MAX_BUCKETS: usize = 32;

/// Clamp a caller's requested timer resolution into
/// `[MIN_TIMER_RESOLUTION, MAX_TIMER_RESOLUTION]`.
#[inline]
pub const fn clamp_resolution(desired_100ns: u32) -> u32 {
    if desired_100ns < MIN_TIMER_RESOLUTION {
        MIN_TIMER_RESOLUTION
    } else if desired_100ns > MAX_TIMER_RESOLUTION {
        MAX_TIMER_RESOLUTION
    } else {
        desired_100ns
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ResolutionBucket {
    resolution: u32,
    refs: u32,
}

/// Ref-counted active timer-resolution request table backing
/// `ExSetTimerResolution`, `NtSetTimerResolution`, `ExQueryTimerResolution`,
/// and `NtQueryTimerResolution`.
pub struct TimerResolutionTable {
    buckets: [ResolutionBucket; MAX_BUCKETS],
    active: u32,
}

impl TimerResolutionTable {
    /// Create a table at the default [`MAX_TIMER_RESOLUTION`] (15.625 ms).
    pub const fn new() -> Self {
        Self {
            buckets: [ResolutionBucket {
                resolution: 0,
                refs: 0,
            }; MAX_BUCKETS],
            active: MAX_TIMER_RESOLUTION,
        }
    }

    /// Return `(maximum_time, minimum_time, current_time)` in 100 ns units.
    #[inline]
    pub const fn query(&self) -> (u32, u32, u32) {
        (MAX_TIMER_RESOLUTION, MIN_TIMER_RESOLUTION, self.active)
    }

    /// Currently active timer resolution in 100 ns units.
    #[cfg(test)]
    #[inline]
    pub const fn current(&self) -> u32 {
        self.active
    }

    /// Add (`enable = true`) or release (`enable = false`) a request for
    /// `desired_100ns` (clamped to `[MIN_TIMER_RESOLUTION, MAX_TIMER_RESOLUTION]`)
    /// and return the resulting active system resolution.
    pub fn set(&mut self, desired_100ns: u32, enable: bool) -> u32 {
        let res = clamp_resolution(desired_100ns);
        if enable {
            if let Some(slot) = self
                .buckets
                .iter_mut()
                .find(|b| b.refs > 0 && b.resolution == res)
            {
                slot.refs = slot.refs.saturating_add(1);
            } else if let Some(slot) = self.buckets.iter_mut().find(|b| b.refs == 0) {
                slot.resolution = res;
                slot.refs = 1;
            } else if let Some(coarsest) = self.buckets.iter_mut().max_by_key(|b| b.resolution) {
                // Table saturated: fold into the coarsest bucket conservatively
                // (never make the active period coarser than requested).
                coarsest.resolution = coarsest.resolution.min(res);
                coarsest.refs = coarsest.refs.saturating_add(1);
            }
        } else if let Some(slot) = self
            .buckets
            .iter_mut()
            .find(|b| b.refs > 0 && b.resolution == res)
        {
            slot.refs -= 1;
            if slot.refs == 0 {
                slot.resolution = 0;
            }
        }
        self.recompute();
        self.active
    }

    fn recompute(&mut self) {
        let mut best = MAX_TIMER_RESOLUTION;
        for b in &self.buckets {
            if b.refs > 0 && b.resolution < best {
                best = b.resolution;
            }
        }
        self.active = best;
    }
}

impl Default for TimerResolutionTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the next one-shot hardware timer delta (in 100 ns units) for a CPU
/// at `now`:
/// - Busy CPUs (or CPU 0 when any CPU is busy) cap the delta at
///   `active_period_100ns` so scheduler quanta and `KUSER_SHARED_DATA` stay
///   accurate at the requested resolution.
/// - Idle CPUs (`allow_idle_stretch = true`) stretch up to
///   [`MAX_IDLE_TICK_100NS`] (100 ms) unless `next_timer_due` arrives sooner.
/// - Any pending local timer (`next_timer_due`) pulls the delta earlier down to
///   [`MIN_DEADLINE_100NS`].
#[inline]
pub const fn next_deadline_100ns(
    now: u64,
    active_period_100ns: u64,
    next_timer_due: Option<u64>,
    allow_idle_stretch: bool,
) -> u64 {
    let base = if active_period_100ns < MIN_DEADLINE_100NS {
        MIN_DEADLINE_100NS
    } else {
        active_period_100ns
    };
    let ceiling = if allow_idle_stretch && MAX_IDLE_TICK_100NS > base {
        MAX_IDLE_TICK_100NS
    } else {
        base
    };
    let delta = match next_timer_due {
        Some(due) => {
            let rem = due.saturating_sub(now);
            if rem < ceiling { rem } else { ceiling }
        }
        None => ceiling,
    };
    if delta < MIN_DEADLINE_100NS {
        MIN_DEADLINE_100NS
    } else {
        delta
    }
}

/// Decide whether an newly inserted timer or tightened resolution with target
/// deadline `target_due` requires pulling the local CPU's currently armed
/// deadline (`armed_due`) forward. Returns `Some(delta_100ns)` when an earlier
/// hardware re-arm is needed.
#[inline]
pub const fn rearm_earlier_delta_100ns(now: u64, target_due: u64, armed_due: u64) -> Option<u64> {
    if target_due >= armed_due {
        return None;
    }
    let rem = target_due.saturating_sub(now);
    let clamped = if rem < MIN_DEADLINE_100NS {
        MIN_DEADLINE_100NS
    } else {
        rem
    };
    Some(clamped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_resolution_bounds() {
        assert_eq!(clamp_resolution(0), MIN_TIMER_RESOLUTION);
        assert_eq!(clamp_resolution(1_000), MIN_TIMER_RESOLUTION);
        assert_eq!(clamp_resolution(10_000), 10_000);
        assert_eq!(clamp_resolution(MAX_TIMER_RESOLUTION), MAX_TIMER_RESOLUTION);
        assert_eq!(clamp_resolution(500_000), MAX_TIMER_RESOLUTION);
    }

    #[test]
    fn resolution_table_refcounts_and_restores() {
        let mut tab = TimerResolutionTable::default();
        assert_eq!(
            tab.query(),
            (
                MAX_TIMER_RESOLUTION,
                MIN_TIMER_RESOLUTION,
                MAX_TIMER_RESOLUTION
            )
        );
        assert_eq!(tab.current(), MAX_TIMER_RESOLUTION);

        // Two callers request 2 ms and 1 ms; active is 1 ms.
        assert_eq!(tab.set(20_000, true), 20_000);
        assert_eq!(tab.set(10_000, true), 10_000);
        assert_eq!(tab.set(10_000, true), 10_000);
        // Releasing one 1 ms ref keeps 1 ms active.
        assert_eq!(tab.set(10_000, false), 10_000);
        // Releasing second 1 ms ref falls back to 2 ms.
        assert_eq!(tab.set(10_000, false), 20_000);
        // Releasing unknown resolution is a no-op.
        assert_eq!(tab.set(7_500, false), 20_000);
        // Releasing 2 ms restores default 15.625 ms.
        assert_eq!(tab.set(20_000, false), MAX_TIMER_RESOLUTION);
    }

    #[test]
    fn resolution_table_saturation_preserves_finest() {
        let mut tab = TimerResolutionTable::new();
        for i in 0..MAX_BUCKETS {
            let req = 20_000 + (i as u32) * 1_000;
            tab.set(req, true);
        }
        assert_eq!(tab.current(), 20_000);
        // 33rd distinct request at 5 ms must still tighten active resolution.
        assert_eq!(tab.set(5_000, true), 5_000);
    }

    #[test]
    fn next_deadline_busy_idle_and_high_res() {
        let now = 10_000_000;
        let period = u64::from(MAX_TIMER_RESOLUTION);
        // Busy without timer -> active period.
        assert_eq!(next_deadline_100ns(now, period, None, false), period);
        // Busy with far timer -> still capped at active period.
        assert_eq!(
            next_deadline_100ns(now, period, Some(now + 5_000_000), false),
            period
        );
        // Busy with 2 ms high-res timer -> pulled forward to 2 ms.
        assert_eq!(
            next_deadline_100ns(now, period, Some(now + 20_000), false),
            20_000
        );
        // Overdue timer -> clamped to MIN_DEADLINE_100NS.
        assert_eq!(
            next_deadline_100ns(now, period, Some(now - 500), false),
            MIN_DEADLINE_100NS
        );
        // Idle without timer -> stretches to MAX_IDLE_TICK_100NS (100 ms).
        assert_eq!(
            next_deadline_100ns(now, period, None, true),
            MAX_IDLE_TICK_100NS
        );
        // Idle with timer in 40 ms -> wakes at 40 ms.
        assert_eq!(
            next_deadline_100ns(now, period, Some(now + 400_000), true),
            400_000
        );
        // Idle with timer in 500 ms -> bounded by MAX_IDLE_TICK_100NS.
        assert_eq!(
            next_deadline_100ns(now, period, Some(now + 5_000_000), true),
            MAX_IDLE_TICK_100NS
        );
        // Tiny active period clamps safely to MIN_DEADLINE_100NS.
        assert_eq!(next_deadline_100ns(now, 0, None, false), MIN_DEADLINE_100NS);
    }

    #[test]
    fn rearm_earlier_decision() {
        let now = 500_000;
        let armed = now + 156_250;
        assert_eq!(rearm_earlier_delta_100ns(now, armed, armed), None);
        assert_eq!(rearm_earlier_delta_100ns(now, armed + 10, armed), None);
        assert_eq!(
            rearm_earlier_delta_100ns(now, now + 10_000, armed),
            Some(10_000)
        );
        assert_eq!(
            rearm_earlier_delta_100ns(now, now - 100, armed),
            Some(MIN_DEADLINE_100NS)
        );
    }
}
