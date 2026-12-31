//! `KTIMER2` through the routines drivers call, in storage of the
//! caller's.

#![deny(unsafe_code)]

use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

static GROUP: Group = Group {
    names: &["timer.timer2"],
    run,
    manual: false,
};

fn run(r: &mut Report, _: &BootInfo) {
    match crate::kcore::timer2::self_test() {
        Ok(calls) => r.ok_with("timer.timer2", format_args!("{calls} callbacks")),
        Err(why) => r.fail("timer.timer2", format_args!("{why}")),
    }
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
