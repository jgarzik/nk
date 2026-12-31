//! Callback objects and one-time initialisation, through the routines
//! drivers call, with routines as a driver has them.

#![deny(unsafe_code)]

use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

static GROUP: Group = Group {
    names: &["ex.callback", "rtl.run-once"],
    run,
    manual: false,
};

fn run(r: &mut Report, _: &BootInfo) {
    match crate::executive::callback::self_test() {
        Ok(called) => r.ok_with("ex.callback", format_args!("{called} routines called")),
        Err(why) => r.fail("ex.callback", format_args!("{why}")),
    }
    match crate::rtl::once::self_test() {
        Ok(runs) => r.ok_with("rtl.run-once", format_args!("{runs} runs")),
        Err(why) => r.fail("rtl.run-once", format_args!("{why}")),
    }
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
