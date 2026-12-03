//! Time on x86-64: the TSC as the counter, the local APIC timer as the
//! clock interrupt.
//!
//! Neither says how fast it runs, so both are measured against the ACPI
//! power-management timer (with HPET fallback when no PM timer exists),
//! taking the median of three 20 ms windows to reject SMI/VM jitter (BOOT-4).

use super::apic;
use crate::hal::platform;
use crate::mm;
use nk_acpi::{PM_TIMER_HZ, PmTimer, PmTimerAddress, pm_timer_delta};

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
/// Bit 13 of `GCAP_ID`: 1 if the HPET main counter is 64-bit, 0 if 32-bit.
const HPET_CAP_COUNT_SIZE_64: u64 = 1 << 13;
const HPET_CONFIGURATION: usize = 0x10;
const HPET_COUNTER: usize = 0xF0;
const HPET_ENABLE: u64 = 1;

/// Compute elapsed HPET main-counter ticks handling both 64-bit and 32-bit
/// (`COUNT_SIZE_CAP == 0`) counter wraparound.
fn hpet_delta(now: u64, start: u64, is_64bit: bool) -> u64 {
    if is_64bit {
        now.wrapping_sub(start)
    } else {
        u64::from((now as u32).wrapping_sub(start as u32))
    }
}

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

/// Spin bounds so a stuck or unimplemented PM timer / HPET cannot hang boot
/// indefinitely (`PORT-4`).
const MAX_EDGE_SPINS: u32 = 10_000_000;
const MAX_WINDOW_SPINS: u64 = 200_000_000;

/// Wait for `ticks` of the PM timer to pass, from its next change.
/// Returns `Some((tsc_delta, apic_ticks))` over the window, or `None` if the
/// counter fails to advance within the spin bound.
fn pm_window(timer: PmTimer, read_pm: impl Fn() -> u32, ticks: u32) -> Option<(u64, u64)> {
    // Start on an edge, so the window is not short by a partial tick.
    let first = read_pm();
    let mut start = read_pm();
    let mut spins = 0u32;
    while start == first {
        spins += 1;
        if spins >= MAX_EDGE_SPINS {
            return None;
        }
        core::hint::spin_loop();
        start = read_pm();
    }
    apic::timer_count_down();
    let begin = super::counter();
    let mut window_spins = 0u64;
    while pm_timer_delta(timer, start, read_pm()) < ticks {
        window_spins += 1;
        if window_spins >= MAX_WINDOW_SPINS {
            return None;
        }
        core::hint::spin_loop();
    }
    let end = super::counter();
    let apic_ticks = u64::from(apic::timer_elapsed());
    Some((end.saturating_sub(begin), apic_ticks))
}

/// Calibrate TSC and APIC timer against the ACPI PM timer (I/O port or MMIO).
fn calibrate_via_pm_timer(timer: PmTimer) -> Result<u64, &'static str> {
    let mut tsc_samples = [0u64; SAMPLES];
    let mut apic_samples = [0u64; SAMPLES];
    match timer.address {
        PmTimerAddress::IoPort(port) => {
            for i in 0..SAMPLES {
                let (tsc, apic_ticks) = pm_window(timer, || inl(port), PM_WINDOW)
                    .ok_or("ACPI PM timer did not advance")?;
                tsc_samples[i] = tsc;
                apic_samples[i] = apic_ticks;
            }
        }
        PmTimerAddress::Mmio(pa) => {
            let prot = nk_mm::protect::protection(
                nk_mm::protect::PAGE_READWRITE | nk_mm::protect::PAGE_NOCACHE,
            )
            .ok_or("cannot compute PM timer protection")?;
            let reg = mm::io::map_physical(pa, 4, prot).ok_or("cannot map MMIO ACPI PM timer")?;
            let read_mmio = || -> u32 {
                // SAFETY: `reg` maps the 32-bit MMIO PM timer counter.
                unsafe { reg.cast::<u32>().read_volatile() }
            };
            let mut ok = true;
            for i in 0..SAMPLES {
                if let Some((tsc, apic_ticks)) = pm_window(timer, read_mmio, PM_WINDOW) {
                    tsc_samples[i] = tsc;
                    apic_samples[i] = apic_ticks;
                } else {
                    ok = false;
                    break;
                }
            }
            // SAFETY: `reg` came from `map_physical` above and is not used after.
            unsafe { mm::io::unmap_physical(reg, 4) };
            if !ok {
                return Err("MMIO ACPI PM timer did not advance");
            }
        }
    }
    let scale = 1000 / WINDOW_MS;
    apic::set_timer_rate(median3(apic_samples) * scale);
    Ok(median3(tsc_samples) * scale)
}

/// Calibrate TSC and APIC timer against the HPET main counter when no ACPI
/// PM timer is available or the PM timer fails to advance (BOOT-4, PORT-4).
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

    let cap = read64(HPET_CAPABILITIES);
    let is_64bit = (cap & HPET_CAP_COUNT_SIZE_64) != 0;
    let period_fs = cap >> 32;
    if period_fs == 0 || period_fs > 100_000_000 {
        // SAFETY: `base` came from `map_physical` above and is not used after.
        unsafe { mm::io::unmap_physical(base, HPET_PAGE) };
        return Err("HPET reports implausible counter period");
    }
    let was_cfg = read64(HPET_CONFIGURATION);
    if was_cfg & HPET_ENABLE == 0 {
        write64(HPET_CONFIGURATION, was_cfg | HPET_ENABLE);
    }
    // 20 ms = 20_000_000_000_000 fs.
    let target_ticks =
        (u128::from(WINDOW_MS) * 1_000_000_000_000u128 / u128::from(period_fs)).max(1) as u64;
    let read_counter = || -> u64 {
        let v = read64(HPET_COUNTER);
        if is_64bit { v } else { u64::from(v as u32) }
    };
    let mut tsc_samples = [0u64; SAMPLES];
    let mut apic_samples = [0u64; SAMPLES];
    let mut stalled = false;
    for i in 0..SAMPLES {
        let first = read_counter();
        let mut start = read_counter();
        let mut spins = 0u32;
        while start == first {
            spins += 1;
            if spins >= MAX_EDGE_SPINS {
                stalled = true;
                break;
            }
            core::hint::spin_loop();
            start = read_counter();
        }
        if stalled {
            break;
        }
        apic::timer_count_down();
        let begin = super::counter();
        let mut window_spins = 0u64;
        while hpet_delta(read_counter(), start, is_64bit) < target_ticks {
            window_spins += 1;
            if window_spins >= MAX_WINDOW_SPINS {
                stalled = true;
                break;
            }
            core::hint::spin_loop();
        }
        if stalled {
            break;
        }
        let end = super::counter();
        tsc_samples[i] = end.saturating_sub(begin);
        apic_samples[i] = u64::from(apic::timer_elapsed());
    }
    if was_cfg & HPET_ENABLE == 0 {
        write64(HPET_CONFIGURATION, was_cfg);
    }
    // SAFETY: `base` came from `map_physical` above and is not used after.
    unsafe { mm::io::unmap_physical(base, HPET_PAGE) };
    if stalled {
        return Err("HPET main counter did not advance");
    }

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
        match calibrate_via_pm_timer(timer) {
            Ok(freq) => return Ok(freq),
            Err(why) => {
                if fw.hpet.is_some() {
                    kprintln!("clock: {why}; falling back to HPET");
                } else {
                    return Err(why);
                }
            }
        }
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
