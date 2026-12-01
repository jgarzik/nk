//! Time on x86-64: the TSC as the counter, the local APIC timer as the
//! clock interrupt.
//!
//! Neither says how fast it runs, so both are measured against the ACPI
//! power-management timer (with HPET fallback when no PM timer exists),
//! taking the median of three 20 ms windows to reject SMI/VM jitter (BOOT-4).

use super::apic;
use crate::hal::platform;
use crate::mm;
use nk_acpi::{PM_TIMER_HZ, PmTimer, pm_timer_delta};

/// `(vector, IRQL)` of the clock interrupt: Windows' CLOCK_LEVEL.
pub const CLOCK: (u32, u8) = (0xD1, 13);

/// Number of calibration samples taken; the median suppresses single-window jitter.
const SAMPLES: usize = 3;
/// Window length in milliseconds for each calibration sample (3 x 20 ms = 60 ms).
const WINDOW_MS: u64 = 20;
/// PM timer ticks in one calibration window (20 ms).
const PM_WINDOW: u32 = (PM_TIMER_HZ / (1000 / WINDOW_MS)) as u32;

const HPET_PAGE: usize = 4096;
const HPET_CAPABILITIES: usize = 0x00;
const HPET_CONFIGURATION: usize = 0x10;
const HPET_COUNTER: usize = 0xF0;
const HPET_ENABLE: u64 = 1;

fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: reading the power-management timer's counter register has
    // no side effects.
    unsafe {
        core::arch::asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack));
    }
    value
}

fn median3(mut v: [u64; SAMPLES]) -> u64 {
    if v[0] > v[1] {
        v.swap(0, 1);
    }
    if v[1] > v[2] {
        v.swap(1, 2);
    }
    if v[0] > v[1] {
        v.swap(0, 1);
    }
    v[1]
}

/// Wait for `ticks` of the PM timer to pass, from its next change.
/// Returns `(tsc_delta, apic_ticks)` over the window.
fn pm_window(timer: PmTimer, ticks: u32) -> (u64, u64) {
    // Start on an edge, so the window is not short by a partial tick.
    let first = inl(timer.port);
    let mut start = inl(timer.port);
    while start == first {
        start = inl(timer.port);
    }
    apic::timer_count_down();
    let begin = super::counter();
    while pm_timer_delta(timer, start, inl(timer.port)) < ticks {
        core::hint::spin_loop();
    }
    let end = super::counter();
    let apic_ticks = u64::from(apic::timer_elapsed());
    (end.saturating_sub(begin), apic_ticks)
}

/// Calibrate TSC and APIC timer against the HPET main counter when no ACPI
/// PM timer is available (BOOT-4).
fn calibrate_via_hpet(hpet_pa: u64) -> Result<u64, &'static str> {
    let prot =
        nk_mm::protect::protection(nk_mm::protect::PAGE_READWRITE | nk_mm::protect::PAGE_NOCACHE)
            .ok_or("cannot compute HPET protection")?;
    let base = mm::io::map_physical(hpet_pa, HPET_PAGE, prot)
        .ok_or("cannot map HPET registers for clock calibration")?;
    let read64 = |off: usize| -> u64 {
        // SAFETY: `base` maps the 4 KiB HPET register page.
        unsafe { base.add(off).cast::<u64>().read_volatile() }
    };
    let write64 = |off: usize, val: u64| {
        // SAFETY: `base` maps the 4 KiB HPET register page.
        unsafe { base.add(off).cast::<u64>().write_volatile(val) }
    };

    let period_fs = read64(HPET_CAPABILITIES) >> 32;
    if period_fs == 0 || period_fs > 100_000_000 {
        mm::io::unmap_physical(base, HPET_PAGE);
        return Err("HPET reports implausible counter period");
    }
    let was_cfg = read64(HPET_CONFIGURATION);
    if was_cfg & HPET_ENABLE == 0 {
        write64(HPET_CONFIGURATION, was_cfg | HPET_ENABLE);
    }
    // 20 ms = 20_000_000_000_000 fs.
    let target_ticks =
        (u128::from(WINDOW_MS) * 1_000_000_000_000u128 / u128::from(period_fs)).max(1) as u64;
    let mut tsc_samples = [0u64; SAMPLES];
    let mut apic_samples = [0u64; SAMPLES];
    for i in 0..SAMPLES {
        let first = read64(HPET_COUNTER);
        let mut start = read64(HPET_COUNTER);
        while start == first {
            start = read64(HPET_COUNTER);
        }
        apic::timer_count_down();
        let begin = super::counter();
        while read64(HPET_COUNTER).wrapping_sub(start) < target_ticks {
            core::hint::spin_loop();
        }
        let end = super::counter();
        tsc_samples[i] = end.saturating_sub(begin);
        apic_samples[i] = u64::from(apic::timer_elapsed());
    }
    if was_cfg & HPET_ENABLE == 0 {
        write64(HPET_CONFIGURATION, was_cfg);
    }
    mm::io::unmap_physical(base, HPET_PAGE);

    let scale = 1000 / WINDOW_MS;
    apic::set_timer_rate(median3(apic_samples) * scale);
    Ok(median3(tsc_samples) * scale)
}

/// Check CPUID leaf `0x8000_0007` EDX bit 8 (Invariant TSC) and warn once if
/// the CPU does not advertise an invariant TSC.
fn check_invariant_tsc() {
    let max_ext = core::arch::x86_64::__cpuid_count(0x8000_0000, 0).eax;
    let invariant = max_ext >= 0x8000_0007
        && (core::arch::x86_64::__cpuid_count(0x8000_0007, 0).edx & (1 << 8)) != 0;
    if !invariant {
        kprintln!("clock: warning: CPU does not advertise invariant TSC");
    }
}

/// Measure the TSC's frequency, and the APIC timer's against it.
pub fn calibrate() -> Result<u64, &'static str> {
    check_invariant_tsc();
    let fw = &platform::get().firmware;
    if let Some(timer) = fw.pm_timer {
        let mut tsc_samples = [0u64; SAMPLES];
        let mut apic_samples = [0u64; SAMPLES];
        for i in 0..SAMPLES {
            let (tsc, apic_ticks) = pm_window(timer, PM_WINDOW);
            tsc_samples[i] = tsc;
            apic_samples[i] = apic_ticks;
        }
        let scale = 1000 / WINDOW_MS;
        apic::set_timer_rate(median3(apic_samples) * scale);
        return Ok(median3(tsc_samples) * scale);
    }
    if let Some(hpet_pa) = fw.hpet {
        return calibrate_via_hpet(hpet_pa);
    }
    Err("no ACPI PM timer or HPET available to calibrate clock")
}

/// Start the periodic clock interrupt. The period is given in counter
/// ticks; the APIC timer has its own rate, measured in `calibrate`.
pub fn start(period: u64, frequency: u64) {
    apic::timer_periodic(CLOCK.0, period, frequency);
}

/// Nothing to do: the APIC timer reloads itself.
pub fn next() {}
