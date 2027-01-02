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

    // 2. Per-process `NtSetTimerResolution`: unset release writes the active
    //    resolution to `*CurrentResolution` and returns
    //    `STATUS_TIMER_RESOLUTION_NOT_SET`, cannot drop a kernel request,
    //    faults with `STATUS_ACCESS_VIOLATION` on null/unwritable out pointer
    //    without changing ownership, replaces the process's single slot on
    //    repeated sets, and releases automatically on process exit
    //    (`oracle/user/timer.txt`).
    let mut cur_out = 0xDEAD_BEEFu32;
    // SAFETY: valid kernel out pointer.
    let st_unset = unsafe { zw::ZwSetTimerResolution(10_000, 0, &raw mut cur_out) };
    if st_unset != STATUS_TIMER_RESOLUTION_NOT_SET || cur_out != MAX_TIMER_RESOLUTION {
        return Err("NtSetTimerResolution(FALSE) unset did not return NOT_SET + active res");
    }
    // Null out pointer must fault with STATUS_ACCESS_VIOLATION even on unset
    // release (measured on Windows 10 19045.2006 in `oracle/user/timer.txt`).
    // SAFETY: testing null pointer handling at syscall boundary.
    let st_null_dis = unsafe { zw::ZwSetTimerResolution(10_000, 0, core::ptr::null_mut()) };
    if st_null_dis != nk_ntabi::status::STATUS_ACCESS_VIOLATION {
        return Err("NtSetTimerResolution(FALSE, NULL) did not return STATUS_ACCESS_VIOLATION");
    }
    let _ = crate::kcore::exports::ExSetTimerResolution(10_000, 1);
    cur_out = 0;
    // SAFETY: valid kernel out pointer.
    let st_iso = unsafe { zw::ZwSetTimerResolution(10_000, 0, &raw mut cur_out) };
    let still_1ms = time::active_resolution();
    let _ = crate::kcore::exports::ExSetTimerResolution(0, 0);
    if st_iso != STATUS_TIMER_RESOLUTION_NOT_SET || cur_out != 10_000 || still_1ms != 10_000 {
        return Err("NtSetTimerResolution(FALSE) interfered with kernel ExSetTimerResolution");
    }

    // `SystemProcessorPerformanceInformation` (class 8): non-multiples of 48
    // bytes (0, 47, 49, 4096) fail with `STATUS_INFO_LENGTH_MISMATCH` and
    // report `48 * active_cpus`; multiples >= 48 succeed (`oracle/user/timer.txt`).
    {
        let cpus = (crate::kcore::smp::active_processor_count(0) as usize).max(1);
        let expected_all = u32::try_from(cpus * 48).unwrap_or(u32::MAX);
        let mut big = [0u8; 4096];
        for bad_len in [0u32, 47, 49, 4096] {
            let mut rl = 0u32;
            // SAFETY: stack buffer and out length.
            let st = unsafe {
                zw::ZwQuerySystemInformation(8, big.as_mut_ptr().cast(), bad_len, &raw mut rl)
            };
            if st != nk_ntabi::status::STATUS_INFO_LENGTH_MISMATCH || rl != expected_all {
                return Err("sysinfo class 8 accepted non-multiple of 48 or wrong ReturnLength");
            }
        }
        let mut rl_over = 0u32;
        // SAFETY: 4080 is a multiple of 48 <= 4096.
        let st_over = unsafe {
            zw::ZwQuerySystemInformation(8, big.as_mut_ptr().cast(), 4080, &raw mut rl_over)
        };
        if st_over != STATUS_SUCCESS || rl_over != expected_all {
            return Err("sysinfo class 8 rejected multiple-of-48 buffer >= all CPUs");
        }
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
        // Replace with 1 ms into NULL out pointer must fault with
        // STATUS_ACCESS_VIOLATION and preserve the prior 2 ms request.
        // SAFETY: testing null pointer rollback at syscall boundary.
        let st_null_rep = unsafe { zw::ZwSetTimerResolution(10_000, 1, core::ptr::null_mut()) };
        if st_null_rep != nk_ntabi::status::STATUS_ACCESS_VIOLATION
            || time::active_resolution() != 20_000
        {
            return Err("child NtSetTimerResolution(1ms, TRUE, NULL) did not preserve 2ms");
        }
        // Release into NULL out pointer must fault and preserve the 2 ms request.
        // SAFETY: testing null pointer rollback at syscall boundary.
        let st_null_rel = unsafe { zw::ZwSetTimerResolution(0, 0, core::ptr::null_mut()) };
        if st_null_rel != nk_ntabi::status::STATUS_ACCESS_VIOLATION
            || time::active_resolution() != 20_000
        {
            return Err("child NtSetTimerResolution(0, FALSE, NULL) did not preserve 2ms");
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

    // 4. `KeQueryRuntimeThread` reports real kernel-mode ticks from thread
    //    cycle accounting (not a hardcoded constant) and 0 user ticks for a
    //    kernel thread.
    let me = crate::kcore::thread::CurrentThread::current().ptr();
    let mut ut0 = u32::MAX;
    // SAFETY: `me` is the live current thread and `ut0` is writable.
    let kt0 = unsafe { crate::kcore::exports::KeQueryRuntimeThread(me, &raw mut ut0) };
    time::stall(20_000); // burn >= 20 ms (> 1 tick = 15.625 ms) of kernel time
    let mut ut1 = u32::MAX;
    // SAFETY: `me` is the live current thread and `ut1` is writable.
    let kt1 = unsafe { crate::kcore::exports::KeQueryRuntimeThread(me, &raw mut ut1) };
    if ut0 != 0 || ut1 != 0 || kt1 <= kt0 {
        return Err("KeQueryRuntimeThread did not advance kernel ticks across 20ms spin");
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
