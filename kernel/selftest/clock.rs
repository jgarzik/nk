//! Tests of the clock: the counter, the tick, the shared data page, and
//! NK's second against the host's.

#![deny(unsafe_code)]

use crate::kcore::time;
use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

pub(super) static GROUP: Group = Group {
    names: &[
        "clock.monotonic",
        "clock.tick",
        "clock.shared-page",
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
        "clock.host-mark",
        "seconds marked",
        time::host_mark_test(),
    );
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
