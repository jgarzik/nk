//! Tests of the clock: the counter, the tick, the shared data page, dynamic
//! timer resolution / sub-tick deadlines, and NK's second against the host's.

use crate::kcore::time;
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::clock::{MAX_TIMER_RESOLUTION, MIN_TIMER_RESOLUTION};
use crate::test::{Group, Report};

pub(super) static GROUP: Group = Group {
    names: &[
        "clock.monotonic",
        "clock.tick",
        "clock.shared-page",
        "clock.dynamic-resolution",
        "clock.host-mark",
    ],
    run,
    manual: false,
};

fn counted(r: &mut Report, name: &str, what: &str, result: Result<u64, &'static str>) {
    match result {
        Ok(n) => r.ok_with(name, format_args!("{n} {what}")),
        Err(why) => r.fail(name, format_args!("{why}")),
    }
}

/// Verify `ExQueryTimerResolution` / `ExSetTimerResolution` ref-counting,
/// sub-tick high-resolution delay wakeups, and restoration to the default tick.
fn dynamic_resolution_test() -> Result<u64, &'static str> {
    let (mut max_t, mut min_t, mut cur_t) = (0u32, 0u32, 0u32);
    // SAFETY: three writable stack locals.
    unsafe {
        crate::kcore::exports::ExQueryTimerResolution(
            &raw mut max_t,
            &raw mut min_t,
            &raw mut cur_t,
        );
    }
    if (max_t, min_t, cur_t)
        != (
            MAX_TIMER_RESOLUTION,
            MIN_TIMER_RESOLUTION,
            MAX_TIMER_RESOLUTION,
        )
    {
        return Err("default timer resolution bounds mismatch");
    }

    // Tighten to 2 ms (20_000 x 100 ns) and then 0.5 ms, checking ref-counting.
    let r2 = crate::kcore::exports::ExSetTimerResolution(20_000, 1);
    if r2 != 20_000 {
        return Err("ExSetTimerResolution(2ms) did not activate 2ms");
    }
    let r05 = crate::kcore::exports::ExSetTimerResolution(1_000, 1);
    if r05 != MIN_TIMER_RESOLUTION {
        return Err("ExSetTimerResolution below minimum did not clamp to 0.5ms");
    }
    // Releasing the 0.5 ms request falls back to the 2 ms request.
    let back2 = crate::kcore::exports::ExSetTimerResolution(1_000, 0);
    if back2 != 20_000 {
        return Err("releasing 0.5ms request did not restore 2ms");
    }
    // Releasing the 2 ms request restores the 15.625 ms default.
    let back_def = crate::kcore::exports::ExSetTimerResolution(20_000, 0);
    if back_def != MAX_TIMER_RESOLUTION {
        return Err("releasing 2ms request did not restore default 15.625ms");
    }

    // Sub-tick one-shot pull-in: a 2 ms `KeDelayExecutionThread` at default
    // 15.625 ms resolution must complete and advance time >= 2 ms without
    // stalling the clock.
    let t0 = time::interrupt_time();
    crate::kcore::wait::delay(-20_000);
    let elapsed_us = (time::interrupt_time().saturating_sub(t0)) / 10;
    if elapsed_us < 1_500 {
        return Err("2 ms sub-tick delay returned too early");
    }
    Ok(elapsed_us)
}

fn run(r: &mut Report, _: &BootInfo) {
    counted(r, "clock.monotonic", "readings", time::monotonic_test());
    counted(r, "clock.tick", "ticks in 250 ms", time::tick_test());
    let shared = time::shared_page_test().and_then(|ticks| {
        if crate::rtl::exports::RtlIsMultiSessionSku() == 0 {
            Err("RtlIsMultiSessionSku reported 0 despite MultiSessionSku flag")
        } else {
            Ok(ticks)
        }
    });
    counted(r, "clock.shared-page", "ticks since boot", shared);
    counted(
        r,
        "clock.dynamic-resolution",
        "us for 2ms delay",
        dynamic_resolution_test(),
    );
    counted(
        r,
        "clock.host-mark",
        "seconds marked",
        time::host_mark_test(),
    );
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
