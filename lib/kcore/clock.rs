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

/// Distinct active per-process resolution levels tracked in exact buckets.
const MAX_BUCKETS: usize = 32;

/// Error returned by [`TimerResolutionTable::set_process`] when releasing a
/// process that holds no active timer-resolution request
/// (`STATUS_TIMER_RESOLUTION_NOT_SET`), carrying the active system resolution
/// that Windows still writes to `*CurrentResolution` (`oracle/user/timer.txt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolutionNotSet {
    /// Active system timer resolution (100 ns units) to write to `*CurrentResolution`.
    pub active: u32,
}

/// Opaque per-process timer-resolution ownership token stored on `Process`
/// (`0` = no active request; `1..=MAX_TIMER_RESOLUTION` = exact bucket key;
/// `OVERFLOW_BIT | res` = overflow bucket ref retaining its clamped resolution
/// for exact rollback). Guarantees one request per process and zero refcount
/// leaks even if more than [`MAX_BUCKETS`] distinct resolutions are requested
/// simultaneously.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessResolution(u32);

impl ProcessResolution {
    /// No active timer-resolution request owned by the process.
    pub const NONE: Self = Self(0);

    const OVERFLOW_BIT: u32 = 1 << 31;

    /// Whether the process currently owns an active timer-resolution request.
    #[inline]
    pub const fn is_set(self) -> bool {
        self.0 != 0
    }

    /// Clamped resolution requested by this process (for both exact and
    /// overflow-bucket tokens), used when rolling back a write fault.
    #[inline]
    pub const fn requested_resolution(self) -> Option<u32> {
        if self.0 != 0 {
            Some(self.0 & !Self::OVERFLOW_BIT)
        } else {
            None
        }
    }

    /// Exact clamped resolution if tracked in a dedicated bucket (not overflow).
    #[cfg(test)]
    #[inline]
    pub const fn exact_resolution(self) -> Option<u32> {
        if self.0 != 0 && (self.0 & Self::OVERFLOW_BIT) == 0 {
            Some(self.0)
        } else {
            None
        }
    }
}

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

/// Active timer-resolution request table backing `ExSetTimerResolution`,
/// `NtSetTimerResolution`, `ExQueryTimerResolution`, and
/// `NtQueryTimerResolution`.
///
/// Kernel driver requests (`ExSetTimerResolution`) and per-process user
/// requests (`NtSetTimerResolution`) are tracked separately:
/// - `ExSetTimerResolution(_, FALSE)` ignores `DesiredTime` per the WDK
///   contract and decrements the kernel reference count, resetting the kernel
///   floor to [`MAX_TIMER_RESOLUTION`] once all kernel requests are released.
/// - `NtSetTimerResolution` owns at most one [`ProcessResolution`] per
///   process, cannot drop kernel or other processes' requests, returns
///   `Err(ResolutionNotSet)` (`STATUS_TIMER_RESOLUTION_NOT_SET`) on release
///   when unset, and releases automatically on process exit.
/// - Beyond `MAX_BUCKETS` distinct simultaneous resolutions, overflow tokens
///   share a monotonic `overflow_min` floor that resets only once
///   `overflow_refs` reaches 0 (conservative: never coarser than requested).
pub struct TimerResolutionTable {
    kernel_refs: u32,
    kernel_min: u32,
    buckets: [ResolutionBucket; MAX_BUCKETS],
    overflow_refs: u32,
    overflow_min: u32,
    active: u32,
}

impl TimerResolutionTable {
    /// Create a table at the default [`MAX_TIMER_RESOLUTION`] (15.625 ms).
    pub const fn new() -> Self {
        Self {
            kernel_refs: 0,
            kernel_min: MAX_TIMER_RESOLUTION,
            buckets: [ResolutionBucket {
                resolution: 0,
                refs: 0,
            }; MAX_BUCKETS],
            overflow_refs: 0,
            overflow_min: MAX_TIMER_RESOLUTION,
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

    /// Apply (`enable = true`) or release (`enable = false`) a kernel-mode
    /// `ExSetTimerResolution` request. Per the WDK contract, `desired_100ns`
    /// is ignored when `enable == false`.
    pub fn set_kernel(&mut self, desired_100ns: u32, enable: bool) -> u32 {
        if enable {
            let res = clamp_resolution(desired_100ns);
            self.kernel_refs = self.kernel_refs.saturating_add(1);
            if res < self.kernel_min {
                self.kernel_min = res;
            }
        } else if self.kernel_refs > 0 {
            self.kernel_refs -= 1;
            if self.kernel_refs == 0 {
                self.kernel_min = MAX_TIMER_RESOLUTION;
            }
        }
        self.recompute();
        self.active
    }

    /// Apply (`enable = true`) or release (`enable = false`) a per-process
    /// `NtSetTimerResolution` request tracked in `owned`. Returns
    /// `Err(ResolutionNotSet)` (`STATUS_TIMER_RESOLUTION_NOT_SET`) if
    /// `enable == false` and `owned` has no active request; ignores
    /// `desired_100ns` when `enable == false`.
    pub fn set_process(
        &mut self,
        owned: &mut ProcessResolution,
        desired_100ns: u32,
        enable: bool,
    ) -> Result<u32, ResolutionNotSet> {
        if !enable {
            if !owned.is_set() {
                return Err(ResolutionNotSet {
                    active: self.active,
                });
            }
            self.release_token(*owned);
            *owned = ProcessResolution::NONE;
            self.recompute();
            return Ok(self.active);
        }
        let res = clamp_resolution(desired_100ns);
        if owned.requested_resolution() == Some(res) {
            return Ok(self.active);
        }
        if owned.is_set() {
            self.release_token(*owned);
        }
        *owned = self.acquire_token(res);
        self.recompute();
        Ok(self.active)
    }

    /// Release any active timer-resolution request owned by an exiting process
    /// (no-op if `owned` is [`ProcessResolution::NONE`]), returning the new
    /// active system resolution.
    pub fn release_process(&mut self, owned: &mut ProcessResolution) -> u32 {
        if owned.is_set() {
            self.release_token(*owned);
            *owned = ProcessResolution::NONE;
            self.recompute();
        }
        self.active
    }

    fn acquire_token(&mut self, res: u32) -> ProcessResolution {
        if let Some(slot) = self
            .buckets
            .iter_mut()
            .find(|b| b.refs > 0 && b.resolution == res)
        {
            slot.refs = slot.refs.saturating_add(1);
            return ProcessResolution(res);
        }
        if let Some(slot) = self.buckets.iter_mut().find(|b| b.refs == 0) {
            slot.resolution = res;
            slot.refs = 1;
            return ProcessResolution(res);
        }
        self.overflow_refs = self.overflow_refs.saturating_add(1);
        if res < self.overflow_min {
            self.overflow_min = res;
        }
        ProcessResolution(ProcessResolution::OVERFLOW_BIT | res)
    }

    fn release_token(&mut self, token: ProcessResolution) {
        if token.0 & ProcessResolution::OVERFLOW_BIT != 0 {
            if self.overflow_refs > 0 {
                self.overflow_refs -= 1;
                if self.overflow_refs == 0 {
                    self.overflow_min = MAX_TIMER_RESOLUTION;
                }
            }
            return;
        }
        if let Some(slot) = self
            .buckets
            .iter_mut()
            .find(|b| b.refs > 0 && b.resolution == token.0)
        {
            slot.refs -= 1;
            if slot.refs == 0 {
                slot.resolution = 0;
            }
        }
    }

    fn recompute(&mut self) {
        let mut best = MAX_TIMER_RESOLUTION;
        if self.kernel_refs > 0 && self.kernel_min < best {
            best = self.kernel_min;
        }
        if self.overflow_refs > 0 && self.overflow_min < best {
            best = self.overflow_min;
        }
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

/// Decide whether a newly inserted timer or tightened resolution with target
/// deadline `target_due` requires pulling the local CPU's currently armed
/// deadline (`armed_due`) forward. Returns `Some(delta_100ns)` only when the
/// clamped new deadline (`now + delta`) is strictly earlier than `armed_due`,
/// guaranteeing monotonic pull-in (never pushing an already-imminent timer out
/// to `now + MIN_DEADLINE_100NS`).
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
    if now.saturating_add(clamped) >= armed_due {
        return None;
    }
    Some(clamped)
}

/// Decide whether entering bounded tickless idle at `now` should stretch the
/// local CPU's one-shot timer beyond `armed_due`.
///
/// Returns `None` if this idle period was already stretched (preventing
/// periodic non-clock interrupts from repeatedly postponing the hardware timer),
/// if `armed_due` is unset or already due, or if any local timer expires at or
/// before `armed_due` (preventing `MIN_DEADLINE_100NS` clamping from pushing a
/// short timer further into the future).
#[inline]
pub const fn enter_idle_stretch_delta_100ns(
    now: u64,
    active_period_100ns: u64,
    next_timer_due: Option<u64>,
    armed_due: u64,
    already_stretched: bool,
) -> Option<u64> {
    if already_stretched || armed_due == 0 || armed_due <= now {
        return None;
    }
    if let Some(due) = next_timer_due
        && due <= armed_due
    {
        return None;
    }
    let delta = next_deadline_100ns(now, active_period_100ns, next_timer_due, true);
    if now.saturating_add(delta) > armed_due {
        Some(delta)
    } else {
        None
    }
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
    fn kernel_resolution_ignores_desired_time_on_release() {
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

        // Two kernel drivers request 2 ms and 1 ms; active is 1 ms.
        assert_eq!(tab.set_kernel(20_000, true), 20_000);
        assert_eq!(tab.set_kernel(10_000, true), 10_000);
        // Releasing with DesiredTime = 0 (mismatched!) still decrements the
        // kernel refcount cleanly; second release restores the 15.625 ms default.
        assert_eq!(tab.set_kernel(0, false), 10_000);
        assert_eq!(tab.set_kernel(0, false), MAX_TIMER_RESOLUTION);
        // Extra release below zero is a harmless no-op.
        assert_eq!(tab.set_kernel(0, false), MAX_TIMER_RESOLUTION);
    }

    #[test]
    fn process_resolution_isolation_replacement_exit_and_overflow() {
        let mut tab = TimerResolutionTable::new();
        let mut p1 = ProcessResolution::NONE;
        let mut p2 = ProcessResolution::NONE;

        assert_eq!(p1.exact_resolution(), None);
        assert_eq!(p1.requested_resolution(), None);
        // Releasing without an active request returns Err with active resolution
        // (`STATUS_TIMER_RESOLUTION_NOT_SET` still writes `*CurrentResolution`).
        assert_eq!(
            tab.set_process(&mut p1, 10_000, false),
            Err(ResolutionNotSet {
                active: MAX_TIMER_RESOLUTION
            })
        );

        // Kernel driver holds 1 ms; user process cannot drop it.
        assert_eq!(tab.set_kernel(10_000, true), 10_000);
        assert_eq!(
            tab.set_process(&mut p1, 10_000, false),
            Err(ResolutionNotSet { active: 10_000 })
        );
        assert_eq!(tab.current(), 10_000);

        // Process 1 sets 2 ms, then replaces with 0.5 ms (same-value set is idempotent).
        assert_eq!(tab.set_process(&mut p1, 20_000, true), Ok(10_000));
        assert_eq!(p1.exact_resolution(), Some(20_000));
        assert_eq!(tab.set_process(&mut p1, 5_000, true), Ok(5_000));
        assert_eq!(tab.set_process(&mut p1, 5_000, true), Ok(5_000));
        // Process 2 sets 0.5 ms too (shares bucket).
        assert_eq!(tab.set_process(&mut p2, 5_000, true), Ok(5_000));
        // Process 1 releases with DesiredTime = 0 (ignored): p2 keeps 0.5 ms active.
        assert_eq!(tab.set_process(&mut p1, 0, false), Ok(5_000));
        assert!(!p1.is_set());
        // Process 2 exits: kernel's 1 ms remains active.
        assert_eq!(tab.release_process(&mut p2), 10_000);
        assert_eq!(tab.release_process(&mut p2), 10_000);
        // Kernel releases: back to default 15.625 ms.
        assert_eq!(tab.set_kernel(0, false), MAX_TIMER_RESOLUTION);

        // Overflow past MAX_BUCKETS tracks distinct processes with zero leaks.
        let mut procs = [ProcessResolution::NONE; MAX_BUCKETS + 4];
        for (i, p) in procs.iter_mut().enumerate() {
            let desired = 20_000 + ((i as u32) * 1_000);
            assert!(tab.set_process(p, desired, true).is_ok());
        }
        assert_eq!(procs[MAX_BUCKETS].exact_resolution(), None);
        assert_eq!(
            procs[MAX_BUCKETS].requested_resolution(),
            Some(20_000 + (MAX_BUCKETS as u32) * 1_000)
        );
        // Overflow token retains its clamped resolution so rollback restores
        // exact resolution after a write fault.
        let saved_overflow = procs[MAX_BUCKETS];
        assert_eq!(
            tab.set_process(&mut procs[MAX_BUCKETS], 5_000, true),
            Ok(5_000)
        );
        let prev_res = saved_overflow.requested_resolution().unwrap();
        assert_eq!(
            tab.set_process(&mut procs[MAX_BUCKETS], prev_res, true),
            Ok(5_000)
        );
        assert_eq!(procs[MAX_BUCKETS].requested_resolution(), Some(prev_res));
        // A 37th process at 5_000 tightens overflow_min to 5_000.
        let mut p_fast = ProcessResolution::NONE;
        assert_eq!(tab.set_process(&mut p_fast, 5_000, true), Ok(5_000));
        assert_eq!(tab.release_process(&mut p_fast), 5_000);
        for p in &mut procs {
            tab.release_process(p);
        }
        assert_eq!(tab.current(), MAX_TIMER_RESOLUTION);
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
        // Never push an already-imminent deadline later via MIN_DEADLINE_100NS clamping.
        let imminent = now + 200;
        assert_eq!(rearm_earlier_delta_100ns(now, now + 100, imminent), None);
        assert_eq!(rearm_earlier_delta_100ns(now, now - 50, imminent), None);
    }

    #[test]
    fn enter_idle_stretch_never_postpones_timers_or_repeats() {
        let now = 1_000_000;
        let period = u64::from(MAX_TIMER_RESOLUTION);
        // First transition from busy (15.625 ms armed) to idle with no timer -> stretch to 100 ms.
        assert_eq!(
            enter_idle_stretch_delta_100ns(now, period, None, now + period, false),
            Some(MAX_IDLE_TICK_100NS)
        );
        // Repeated idle re-entry after a wake-up IRQ must NOT push the deadline forward again.
        assert_eq!(
            enter_idle_stretch_delta_100ns(
                now + 50_000,
                period,
                None,
                now + MAX_IDLE_TICK_100NS,
                true
            ),
            None
        );
        // Short 100 us timer already armed (even with rem < MIN_DEADLINE_100NS) must NOT be pushed out.
        let short_due = now + 800;
        assert_eq!(
            enter_idle_stretch_delta_100ns(now, period, Some(short_due), short_due, false),
            None
        );
        // Overdue timer must NEVER be pushed forward.
        assert_eq!(
            enter_idle_stretch_delta_100ns(now, period, Some(now - 50), now + 500, false),
            None
        );
        // Unset or past armed deadline -> no stretch.
        assert_eq!(
            enter_idle_stretch_delta_100ns(now, period, None, 0, false),
            None
        );
        assert_eq!(
            enter_idle_stretch_delta_100ns(now, period, None, now, false),
            None
        );
        // Timer farther than current busy deadline -> stretch up to that timer (capped at 100 ms).
        assert_eq!(
            enter_idle_stretch_delta_100ns(now, period, Some(now + 400_000), now + period, false),
            Some(400_000)
        );
    }
}
