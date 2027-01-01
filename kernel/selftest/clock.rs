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

/// Verify `ExQueryTimerResolution`, `ExSetTimerResolution` (including ignored
/// `DesiredTime` on release), per-process `NtSetTimerResolution` ownership /
/// isolation / exit cleanup, real-time `SystemProcessorPerformanceInformation`
/// accounting at 0.5 ms, and sub-tick delay wakeups.
fn dynamic_resolution_test() -> Result<u64, &'static str> {
    use crate::process::process;
    use crate::syscall::zw;
    use nk_ntabi::status::{STATUS_SUCCESS, STATUS_TIMER_RESOLUTION_NOT_SET};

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

    // 1. `ExSetTimerResolution`: tighten to 2 ms and 0.5 ms, then release with
    //    `DesiredTime = 0` (WDK contract ignores `DesiredTime` on release).
    let r2 = crate::kcore::exports::ExSetTimerResolution(20_000, 1);
    if r2 != 20_000 {
        return Err("ExSetTimerResolution(2ms) did not activate 2ms");
    }
    let r05 = crate::kcore::exports::ExSetTimerResolution(1_000, 1);
    if r05 != MIN_TIMER_RESOLUTION {
        return Err("ExSetTimerResolution below minimum did not clamp to 0.5ms");
    }
    // At 0.5 ms resolution, `SystemProcessorPerformanceInformation` (class 8)
    // `KernelTime` must still track real elapsed time, not 31x tick count.
    let read_cpu0_kernel_time = || -> u64 {
        let mut buf = [0u8; 48];
        let mut ret = 0u32;
        // SAFETY: stack buffer and out length.
        let st =
            unsafe { zw::ZwQuerySystemInformation(8, buf.as_mut_ptr().cast(), 48, &raw mut ret) };
        if st == STATUS_SUCCESS {
            u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ])
        } else {
            0
        }
    };
    let kt0 = read_cpu0_kernel_time();
    let wt0 = time::interrupt_time();
    crate::kcore::wait::delay(-100_000); // 10 ms at 0.5 ms tick (~20 ticks)
    let wt_delta = time::interrupt_time().saturating_sub(wt0);
    let kt_delta = read_cpu0_kernel_time().saturating_sub(kt0);
    // Releasing both kernel requests with mismatched DesiredTime = 0 must
    // restore default 15.625 ms cleanly.
    let after_one = crate::kcore::exports::ExSetTimerResolution(0, 0);
    if after_one != MIN_TIMER_RESOLUTION {
        return Err("ExSetTimerResolution(0, FALSE) dropped second kernel request prematurely");
    }
    let back_def = crate::kcore::exports::ExSetTimerResolution(0, 0);
    if back_def != MAX_TIMER_RESOLUTION {
        return Err("ExSetTimerResolution(0, FALSE) did not restore default 15.625ms");
    }
    if kt_delta > wt_delta.saturating_mul(4).saturating_add(500_000) {
        return Err("SystemProcessorPerformanceInformation KernelTime inflated at 0.5ms tick");
    }

    // 2. Per-process `NtSetTimerResolution`: unset release returns
    //    `STATUS_TIMER_RESOLUTION_NOT_SET` and cannot drop a kernel request;
    //    repeated sets replace the process's single slot; exiting process
    //    automatically releases its request.
    let mut cur_out = 0u32;
    // SAFETY: valid kernel out pointer.
    let st_unset = unsafe { zw::ZwSetTimerResolution(10_000, 0, &raw mut cur_out) };
    if st_unset != STATUS_TIMER_RESOLUTION_NOT_SET {
        return Err("NtSetTimerResolution(FALSE) without request did not return NOT_SET");
    }
    let _ = crate::kcore::exports::ExSetTimerResolution(10_000, 1);
    // SAFETY: valid kernel out pointer.
    let st_iso = unsafe { zw::ZwSetTimerResolution(10_000, 0, &raw mut cur_out) };
    let still_1ms = time::active_resolution();
    let _ = crate::kcore::exports::ExSetTimerResolution(0, 0);
    if st_iso != STATUS_TIMER_RESOLUTION_NOT_SET || still_1ms != 10_000 {
        return Err("NtSetTimerResolution(FALSE) interfered with kernel ExSetTimerResolution");
    }

    let child = process::create_minimal(b"timeres", process::system_ref(), false)
        .map_err(|_| "create_minimal failed in clock.dynamic-resolution")?;
    let child_res: Result<(), &'static str> = process::with_attached_process(&child, |_| {
        let mut out = 0u32;
        // SAFETY: valid kernel out pointer.
        let st1 = unsafe { zw::ZwSetTimerResolution(20_000, 1, &raw mut out) };
        if st1 != STATUS_SUCCESS || out != 20_000 {
            return Err("child NtSetTimerResolution(2ms, TRUE) failed");
        }
        // Replace with 1 ms; must not leak the 2 ms slot.
        // SAFETY: valid kernel out pointer.
        let st2 = unsafe { zw::ZwSetTimerResolution(10_000, 1, &raw mut out) };
        if st2 != STATUS_SUCCESS || out != 10_000 {
            return Err("child NtSetTimerResolution(1ms, TRUE) replacement failed");
        }
        // Release with mismatched DesiredTime = 0 -> restores default in one call.
        // SAFETY: valid kernel out pointer.
        let st3 = unsafe { zw::ZwSetTimerResolution(0, 0, &raw mut out) };
        if st3 != STATUS_SUCCESS || out != MAX_TIMER_RESOLUTION {
            return Err("child NtSetTimerResolution(0, FALSE) did not restore default");
        }
        // Set again and intentionally leave it active across process exit.
        // SAFETY: valid kernel out pointer.
        let st4 = unsafe { zw::ZwSetTimerResolution(10_000, 1, &raw mut out) };
        if st4 != STATUS_SUCCESS || out != 10_000 {
            return Err("child NtSetTimerResolution(1ms, TRUE) before exit failed");
        }
        Ok(())
    });
    crate::process::user::mark_process_terminated(&child, STATUS_SUCCESS);
    drop(child);
    child_res?;
    if time::active_resolution() != MAX_TIMER_RESOLUTION {
        return Err("process exit did not release its NtSetTimerResolution request");
    }

    // 3. Sub-tick one-shot pull-in: a 2 ms `KeDelayExecutionThread` at default
    //    15.625 ms resolution must complete and advance time >= 2 ms without
    //    stalling the clock.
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
