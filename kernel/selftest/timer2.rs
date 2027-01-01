//! `KTIMER2` through the routines drivers call, in storage of the
//! caller's.

use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

static GROUP: Group = Group {
    names: &["timer.timer2"],
    run,
    manual: false,
};

fn test_user_timer2_teardown() -> Result<(), &'static str> {
    let none = core::ptr::null_mut();
    // Exercise `TIMER_TYPE` (`UserTimer2`) deletion while timers expire across
    // ticks: `timer2_deleted` must settle any in-flight expiry before `ob`
    // frees the body.
    for i in 0u32..32 {
        let mut h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: stack handle pointer in kernel mode.
        let st = unsafe {
            crate::syscall::zw::ZwCreateTimer2(&raw mut h, none, core::ptr::null(), 8, 0x001F_0003)
        };
        if st != 0 || h.is_null() {
            return Err("ZwCreateTimer2 failed in timer2 self-test");
        }
        let due: i64 = -10_000;
        let period: i64 = if i % 2 == 0 { 10_000 } else { 0 };
        // SAFETY: `h` is a live `TIMER_TYPE` handle.
        let st =
            unsafe { crate::syscall::zw::ZwSetTimer2(h, &raw const due, &raw const period, none) };
        if st != 0 {
            let _ = crate::syscall::zw::ZwClose(h);
            return Err("ZwSetTimer2 failed in timer2 self-test");
        }
        if i % 4 == 0 {
            crate::kcore::wait::delay(-200_000);
        }
        let _ = crate::syscall::zw::ZwClose(h);
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    match crate::kcore::timer2::self_test().and_then(|calls| {
        test_user_timer2_teardown()?;
        Ok(calls)
    }) {
        Ok(calls) => r.ok_with("timer.timer2", format_args!("{calls} callbacks")),
        Err(why) => r.fail("timer.timer2", format_args!("{why}")),
    }
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
