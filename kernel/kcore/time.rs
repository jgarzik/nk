//! Time: the clock tick and what drivers read time from.
//!
//! All time comes from one free-running counter (the TSC on x86-64, the
//! generic timer's counter on arm64) and its frequency. The clock
//! interrupt fires 64 times a second, Windows' default, and on each one
//! the kernel recomputes the time from the counter. It does not count
//! interrupts: a tick that is late, or lost, costs no time.
//!
//! Drivers built with the WDK do not call the kernel for the tick count,
//! the interrupt time or the system time. They read them from a page at a
//! fixed address, `KUSER_SHARED_DATA`, so that page is part of the
//! contract and the tick keeps it current.

#![allow(non_snake_case)]

pub(super) use super::interrupt;
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::clock::{
    MAX_TIMER_RESOLUTION, ProcessResolution, ResolutionNotSet, TimerResolutionTable,
    enter_idle_stretch_delta_100ns, next_deadline_100ns, rearm_earlier_delta_100ns,
};
use crate::lib::kcore::{
    BootOnce, CachePadded, CounterScale, TICK_MULTIPLIER, TIME_INCREMENT, micros_to_counter,
    plausible_frequency, ticks_in,
};
use crate::lib::memory::pt::Prot;
pub(super) use crate::{arch, memory};
pub(super) use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use nk_ntabi::ke::{
    SHARED_ACTIVE_GROUP_COUNT, SHARED_ACTIVE_PROCESSOR_COUNT, SHARED_COOKIE,
    SHARED_CYCLES_PER_YIELD, SHARED_DATA, SHARED_DATA_FLAG_ELEVATION_ENABLED,
    SHARED_DATA_FLAG_INSTALLER_DETECT_ENABLED, SHARED_DATA_FLAG_MULTI_SESSION_SKU,
    SHARED_DATA_FLAG_VIRT_ENABLED, SHARED_DATA_FLAGS, SHARED_IMAGE_NUMBER_HIGH,
    SHARED_IMAGE_NUMBER_LOW, SHARED_INTERRUPT_TIME, SHARED_LARGE_PAGE_MINIMUM,
    SHARED_MITIGATION_POLICIES, SHARED_NATIVE_PROCESSOR_ARCHITECTURE, SHARED_NT_BUILD_NUMBER,
    SHARED_NT_MAJOR_VERSION, SHARED_NT_MINOR_VERSION, SHARED_NT_PRODUCT_TYPE,
    SHARED_NT_SYSTEM_ROOT, SHARED_NUMBER_OF_PHYSICAL_PAGES, SHARED_PRODUCT_TYPE_IS_VALID,
    SHARED_QPC_DATA, SHARED_QPC_FREQUENCY, SHARED_SUITE_MASK, SHARED_SYSTEM_CALL,
    SHARED_SYSTEM_TIME, SHARED_TEST_RET_INSTRUCTION, SHARED_TICK_COUNT, SHARED_TICK_MULTIPLIER,
    SHARED_TIME_ZONE_BIAS, SHARED_UNPARKED_PROCESSOR_COUNT,
};

/// Immutable boot-calibrated clock and `KUSER_SHARED_DATA` configuration,
/// published once by [`init`].
pub(super) struct ClockConfig {
    /// Physical frame backing `KUSER_SHARED_DATA`, shared read-only into every
    /// user process at `USER_SHARED_DATA`.
    shared_data_frame: memory::Pa,
    /// The counter's ticks per second.
    frequency: u64,
    /// Precomputed Q48 fixed-point reciprocal multiplier for `interrupt_time()`.
    scale: CounterScale,
    /// The counter's value when time began (kernel start).
    pub(super) epoch: u64,
}

pub(super) static CLOCK: BootOnce<ClockConfig> = BootOnce::new();

/// Physical address of the `KUSER_SHARED_DATA` frame.
pub(crate) fn shared_data_frame() -> memory::Pa {
    CLOCK
        .try_get()
        .map_or(memory::Pa::ZERO, |c| c.shared_data_frame)
}

/// Publish `KUSER_SHARED_DATA.TimeZoneBias` (100 ns units).
pub(crate) fn set_time_zone_bias(bias_100ns: i64) {
    publish(SHARED_TIME_ZONE_BIAS, bias_100ns.cast_unsigned());
}

/// Update `KUSER_SHARED_DATA.ActiveConsoleId` (offset `0x2D8`, verified against
/// Windows 10 19045.2006 `ntkrnlmp.pdb`).
pub(crate) fn set_shared_active_console_id(session_id: u32) {
    const ACTIVE_CONSOLE_ID_OFFSET: usize = 0x2D8;
    let frame = shared_data_frame();
    if !frame.is_zero() {
        let p = crate::memory::phys_to_virt(frame)
            .wrapping_add(ACTIVE_CONSOLE_ID_OFFSET)
            .cast::<u32>();
        // SAFETY: `frame` is the permanently mapped `KUSER_SHARED_DATA` page; offset is 4-byte aligned.
        let slot = unsafe { core::sync::atomic::AtomicU32::from_ptr(p) };
        slot.store(session_id, Ordering::Release);
    }
}

/// Update `KUSER_SHARED_DATA.ConsoleSessionForegroundProcessId` (offset `0x338`,
/// verified against Windows 10 19045.2006 `ntkrnlmp.pdb`).
pub(crate) fn set_shared_console_foreground_pid(pid: u64) {
    const FOREGROUND_PID_OFFSET: usize = 0x338;
    let frame = shared_data_frame();
    if !frame.is_zero() {
        let p = crate::memory::phys_to_virt(frame)
            .wrapping_add(FOREGROUND_PID_OFFSET)
            .cast::<u64>();
        // SAFETY: `frame` is the permanently mapped `KUSER_SHARED_DATA` page; offset is 8-byte aligned.
        let slot = unsafe { core::sync::atomic::AtomicU64::from_ptr(p) };
        slot.store(pid, Ordering::Release);
    }
}

/// Lock tag for [`BOOT_TIME`] and `KUSER_SHARED_DATA.SystemTime` updates.
struct ClockLock;

/// State serialized under [`CLOCK_LOCK`] at `HIGH_LEVEL` (`Rank::Clock`):
/// system wall-clock epoch updates and the ref-counted timer resolution table.
struct ClockState {
    resolution: TimerResolutionTable,
}

/// Serializes `BOOT_TIME`, `SHARED_SYSTEM_TIME`, and timer-resolution updates
/// across CPU 0's clock tick, `NtSetSystemTime` IPIs, and
/// `ExSetTimerResolution` / `NtSetTimerResolution` at `HIGH_LEVEL` (`Rank::Clock`).
static CLOCK_LOCK: super::SpinLock<ClockState> = super::SpinLock::new(
    super::Rank::Clock,
    ClockState {
        resolution: TimerResolutionTable::new(),
    },
);

// ATOMIC(protocol(Lock-Free Publication and Claims)): active system timer resolution in 100 ns units
static ACTIVE_RESOLUTION_100NS: AtomicU32 = AtomicU32::new(MAX_TIMER_RESOLUTION);

// ATOMIC(protocol(Lock-Free Publication and Claims)): per-CPU currently armed local clock deadline (100 ns interrupt_time; 0 = clock not started)
static ARMED_DEADLINE: [CachePadded<AtomicU64>; crate::hal::platform::MAX_CPUS] =
    [const { CachePadded::new(AtomicU64::new(0)) }; crate::hal::platform::MAX_CPUS];

// ATOMIC(protocol(Lock-Free Publication and Claims)): per-CPU flag set once an idle period has stretched its clock deadline so spurious wake IRQs do not keep postponing ticks
static IDLE_STRETCHED: [CachePadded<core::sync::atomic::AtomicBool>;
    crate::hal::platform::MAX_CPUS] =
    [const { CachePadded::new(core::sync::atomic::AtomicBool::new(false)) };
        crate::hal::platform::MAX_CPUS];

// SAFETY: `CLOCK_LOCK` is the singleton lock for `ClockLock`.
unsafe impl crate::lib::kcore::LockRead<ClockLock> for super::spinlock::Guard<'_, ClockState> {}
// SAFETY: as above.
unsafe impl crate::lib::kcore::LockWrite<ClockLock> for super::spinlock::Guard<'_, ClockState> {}

/// Wall-clock time at the epoch, 100 ns units since 1601 (updated under
/// [`CLOCK_LOCK`], lock-free peekable on wall-clock reads and bugcheck
/// callbacks).
static BOOT_TIME: crate::lib::kcore::PeekU64<ClockLock> = crate::lib::kcore::PeekU64::new(0);

/// The counter's ticks per second.
pub(crate) fn frequency() -> u64 {
    CLOCK.try_get().map_or(0, |c| c.frequency)
}

/// Time since the kernel started, in 100 ns units, from the counter now.
#[inline]
pub(crate) fn interrupt_time() -> u64 {
    let Some(c) = CLOCK.try_get() else {
        return 0;
    };
    let count = arch::counter().wrapping_sub(c.epoch);
    c.scale.to_time(count)
}

/// The wall clock now: 100 ns units since 1601, UTC.
pub(crate) fn system_time() -> u64 {
    boot_time().wrapping_add(interrupt_time())
}

/// The wall clock when interrupt time was zero.
pub(crate) fn boot_time() -> u64 {
    BOOT_TIME.peek_acquire()
}

/// Spin for at least `micros` microseconds.
pub(crate) fn stall(micros: u64) {
    let start = arch::counter();
    let wanted = micros_to_counter(micros, frequency());
    while arch::counter().wrapping_sub(start) < wanted {
        core::hint::spin_loop();
    }
}

/// Spin until `done` says so, for `micros` microseconds at most: whether it
/// did. For a device that answers in its own time, where a count of spins
/// measures nothing.
///
/// Only once the clock is calibrated ([`init`]): before that there is no
/// measure of time, and a wait that silently lasted no time at all would
/// report a working device as dead.
pub(crate) fn spin_until(micros: u64, done: impl FnMut() -> bool) -> bool {
    let Some(clock) = CLOCK.try_get() else {
        crate::debug::bugcheck(format_args!("a timed wait before the clock is calibrated"));
    };
    let wanted = micros_to_counter(micros, clock.frequency);
    crate::lib::hal::iommu::poll::poll_until(wanted, arch::counter, done).is_completed()
}

/// Write a `KSYSTEM_TIME` into `KUSER_SHARED_DATA` using Windows' seqlock
/// publication order (`High2Time` -> `LowPart` -> `High1Time`) with atomic
/// `Release` stores so readers on weakly ordered architectures (arm64) never
/// observe a torn 64-bit timestamp.
fn publish(offset: usize, value: u64) {
    debug_assert!(offset.is_multiple_of(4));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "KSYSTEM_TIME.LowPart is the low 32 bits of the 64-bit timestamp"
    )]
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    let field = (SHARED_DATA as *mut u8).wrapping_add(offset);
    let high2_ptr = field.wrapping_add(8).cast::<u32>();
    // SAFETY: the shared page is mapped for the life of the kernel and
    // `offset` is a 4-byte-aligned `KSYSTEM_TIME` inside it.
    let high2 = unsafe { AtomicU32::from_ptr(high2_ptr) };
    high2.store(hi, Ordering::Release);
    if offset.is_multiple_of(8) {
        // 8-byte-aligned fields (`InterruptTime`, `TickCount`,
        // `TimeZoneBias`) can publish `LowPart` + `High1Time` in a single
        // atomic 64-bit store for 64-bit readers.
        // SAFETY: the shared page is permanently mapped and `field` is 8-byte aligned.
        let both = unsafe { AtomicU64::from_ptr(field.cast()) };
        both.store(value, Ordering::Release);
    } else {
        // SAFETY: the shared page is permanently mapped and `field` is 4-byte aligned.
        let low = unsafe { AtomicU32::from_ptr(field.cast()) };
        low.store(lo, Ordering::Release);
        let high1_ptr = field.wrapping_add(4).cast::<u32>();
        // SAFETY: the shared page is permanently mapped and `high1_ptr` is 4-byte aligned.
        let high1 = unsafe { AtomicU32::from_ptr(high1_ptr) };
        high1.store(hi, Ordering::Release);
    }
}

/// Bring the shared page up to date from the counter.
fn update() {
    // Hold `CLOCK_LOCK` at `HIGH_LEVEL` across `interrupt_time()`, reading
    // `BOOT_TIME`, and `publish(SHARED_SYSTEM_TIME)` so `NtSetSystemTime`'s
    // CPU-0 IPI cannot nest between capturing the counter and publishing
    // `SystemTime` (which would otherwise step `SystemTime` backwards).
    let now = {
        let clock = CLOCK_LOCK.lock();
        let now = interrupt_time();
        let boot = BOOT_TIME.get(&clock);
        let sys = boot.wrapping_add(now);
        publish(SHARED_SYSTEM_TIME, sys);
        now
    };
    publish(SHARED_INTERRUPT_TIME, now);
    publish(SHARED_TICK_COUNT, ticks_in(now));
}

/// Convert a 100 ns interval to hardware counter ticks, rounding up and
/// clamping to at least 1 tick so a programmed one-shot timer always fires.
#[inline]
fn delta_100ns_to_counter(delta_100ns: u64, frequency: u64) -> u64 {
    let ticks = (u128::from(delta_100ns) * u128::from(frequency)).div_ceil(10_000_000);
    u64::try_from(ticks).unwrap_or(u64::MAX).max(1)
}

/// Program the local processor's one-shot clock timer for `delta_100ns`,
/// recording a conservative `>= actual_hw_deadline` timestamp in
/// [`ARMED_DEADLINE`] so [`rearm_earlier`] never skips a needed pull-in.
/// Caller must execute with local hardware interrupts masked (or inside the
/// clock ISR).
#[inline]
fn arm_local_100ns(cpu: usize, delta_100ns: u64, from_tick_isr: bool) {
    let Some(cfg) = CLOCK.try_get() else {
        return;
    };
    let ticks = delta_100ns_to_counter(delta_100ns, cfg.frequency);
    if from_tick_isr {
        arch::clock_next(ticks);
    } else {
        arch::clock_arm_delta(ticks);
    }
    if let Some(slot) = ARMED_DEADLINE.get(cpu) {
        let armed_now = interrupt_time();
        slot.store(
            armed_now.saturating_add(delta_100ns).max(1),
            Ordering::Release,
        );
    }
}

/// Currently active system timer resolution in 100 ns units (`5_000..=156_250`).
#[inline]
pub(crate) fn active_resolution() -> u32 {
    ACTIVE_RESOLUTION_100NS.load(Ordering::Acquire)
}

/// Return `(maximum_time, minimum_time, current_time)` timer resolution in
/// 100 ns units (`ExQueryTimerResolution` / `NtQueryTimerResolution`).
pub(crate) fn query_timer_resolution() -> (u32, u32, u32) {
    CLOCK_LOCK.lock().resolution.query()
}

fn rearm_active_ipi(_: usize) {
    rearm_earlier(interrupt_time().saturating_add(u64::from(active_resolution())));
}

/// Pull the local processor's one-shot clock (and CPU 0's shared-page clock
/// when called from an AP) forward after the active timer resolution tightened.
pub(crate) fn nudge_clock_tightened(prev_100ns: u32, active_100ns: u32) {
    rearm_earlier(interrupt_time().saturating_add(u64::from(active_100ns)));
    if active_100ns < prev_100ns
        && super::pcr::current_processor() != 0
        && super::smp::online_count() > 1
    {
        super::ipi::call(
            crate::lib::kcore::topology::CpuSet::single(0),
            rearm_active_ipi,
            0,
        );
    }
}

/// Apply (`enable = true`) or release (`enable = false`) a kernel-mode
/// `ExSetTimerResolution` request (ignoring `desired_100ns` on release per
/// WDK), returning the active resolution in 100 ns units.
pub(crate) fn set_kernel_timer_resolution(desired_100ns: u32, enable: bool) -> u32 {
    let (prev, active) = {
        let mut clock = CLOCK_LOCK.lock();
        let prev = ACTIVE_RESOLUTION_100NS.load(Ordering::Acquire);
        let res = clock.resolution.set_kernel(desired_100ns, enable);
        ACTIVE_RESOLUTION_100NS.store(res, Ordering::Release);
        (prev, res)
    };
    if enable {
        nudge_clock_tightened(prev, active);
    }
    active
}

/// Apply (`enable = true`) or release (`enable = false`) a per-process
/// `NtSetTimerResolution` request stored in `owned`. Returns
/// `Ok((prev_active, new_active))` or `Err(ResolutionNotSet)`
/// (`STATUS_TIMER_RESOLUTION_NOT_SET`) when releasing without an active
/// request. Caller invokes [`nudge_clock_tightened`] after dropping any
/// process lock if `enable`.
pub(crate) fn update_process_timer_resolution(
    owned: &mut ProcessResolution,
    desired_100ns: u32,
    enable: bool,
) -> Result<(u32, u32), ResolutionNotSet> {
    let mut clock = CLOCK_LOCK.lock();
    let prev = ACTIVE_RESOLUTION_100NS.load(Ordering::Acquire);
    let res = clock.resolution.set_process(owned, desired_100ns, enable)?;
    ACTIVE_RESOLUTION_100NS.store(res, Ordering::Release);
    Ok((prev, res))
}

/// Release any active `NtSetTimerResolution` request held by an exiting
/// process.
pub(crate) fn release_process_timer_resolution(owned: &mut ProcessResolution) {
    if !owned.is_set() {
        return;
    }
    let mut clock = CLOCK_LOCK.lock();
    let res = clock.resolution.release_process(owned);
    ACTIVE_RESOLUTION_100NS.store(res, Ordering::Release);
}

/// Pull the current processor's one-shot clock timer forward if `target_due`
/// (in 100 ns `interrupt_time()` units) precedes the currently armed deadline.
pub(crate) fn rearm_earlier(target_due: u64) {
    if CLOCK.try_get().is_none() {
        return;
    }
    let _irq = arch::InterruptsOff::new();
    let cpu = super::pcr::current_processor() as usize;
    let Some(slot) = ARMED_DEADLINE.get(cpu) else {
        return;
    };
    let armed = slot.load(Ordering::Acquire);
    if armed == 0 {
        return;
    }
    let now = interrupt_time();
    if let Some(delta) = rearm_earlier_delta_100ns(now, target_due, armed) {
        arm_local_100ns(cpu, delta, false);
    }
}

/// Stretch the local processor's one-shot clock deadline into bounded tickless
/// idle (`<= 100 ms`) before `hlt`/`wfi`, when idle stretching is permitted on
/// this processor. Caller holds local interrupts masked.
pub(crate) fn enter_idle() {
    if CLOCK.try_get().is_none() {
        return;
    }
    let cpu = super::pcr::current_processor() as usize;
    if !super::thread::clock_idle_stretch_allowed(cpu) {
        return;
    }
    let already_stretched = IDLE_STRETCHED
        .get(cpu)
        .is_some_and(|s| s.load(Ordering::Acquire));
    let now = interrupt_time();
    let active = u64::from(active_resolution());
    let next_due = super::timer::next_due_local();
    let armed = ARMED_DEADLINE
        .get(cpu)
        .map_or(0, |s| s.load(Ordering::Acquire));
    if let Some(delta) =
        enter_idle_stretch_delta_100ns(now, active, next_due, armed, already_stretched)
    {
        arm_local_100ns(cpu, delta, false);
        if let Some(s) = IDLE_STRETCHED.get(cpu) {
            s.store(true, Ordering::Release);
        }
    }
}

/// Pull the local processor's clock deadline back to `<= active_resolution()`
/// upon waking from idle so resumed threads receive exact quanta.
pub(crate) fn exit_idle() {
    if CLOCK.try_get().is_none() {
        return;
    }
    let cpu = super::pcr::current_processor() as usize;
    if let Some(s) = IDLE_STRETCHED.get(cpu) {
        s.store(false, Ordering::Release);
    }
    let now = interrupt_time();
    let active = u64::from(active_resolution());
    rearm_earlier(now.saturating_add(active));
}

pub(super) fn tick(_: u32) {
    let now = interrupt_time();
    arch::percpu().tick();
    super::dpc::watchdog();
    super::timer::tick(now);
    super::thread::tick(now);
    let cpu = super::pcr::current_processor() as usize;
    // Every processor takes the tick; CPU 0 publishes `KUSER_SHARED_DATA`.
    if cpu == 0 {
        update();
    }
    let allow_idle = super::thread::clock_idle_stretch_allowed(cpu);
    let next_due = super::timer::next_due_local();
    let active = u64::from(active_resolution());
    // Re-sample interrupt time after `timer::tick`, `thread::tick`, and
    // `update()` so the next one-shot deadline and `ARMED_DEADLINE` stay
    // synchronized with the hardware counter even under slow emulation.
    let rearm_now = interrupt_time();
    let delta = next_deadline_100ns(rearm_now, active, next_due, allow_idle);
    arm_local_100ns(cpu, delta, true);
    if let Some(s) = IDLE_STRETCHED.get(cpu) {
        s.store(allow_idle, Ordering::Release);
    }
}

/// Start the one-shot clock interrupt on the processor running this code.
pub(crate) fn start_cpu() {
    let _irq = arch::InterruptsOff::new();
    let cpu = super::pcr::current_processor() as usize;
    let active = u64::from(active_resolution());
    let ticks = delta_100ns_to_counter(active, CLOCK.get().frequency);
    arch::clock_start(ticks);
    // Record the armed deadline from a fresh timestamp after `clock_start`
    // (matching `arm_local_100ns`) so `ARMED_DEADLINE` is not skewed early.
    if let Some(slot) = ARMED_DEADLINE.get(cpu) {
        slot.store(
            interrupt_time().saturating_add(active).max(1),
            Ordering::Release,
        );
    }
}

/// Calibrate the counter, map the shared page and start the clock
/// interrupt on this processor.
pub(crate) fn init(info: &BootInfo, cookie: u32) -> Result<(), &'static str> {
    let frequency = arch::clock_calibrate()?;
    if !plausible_frequency(frequency) {
        return Err("the time counter's frequency is implausible");
    }
    let epoch = arch::counter();
    {
        let mut clock = CLOCK_LOCK.lock();
        BOOT_TIME.set(&mut clock, info.boot_time);
    }

    let frame = memory::OwnedFrame::alloc().ok_or("no memory for the shared data page")?;
    let shared_map = memory::map::KernelMapping::map_fixed_at(SHARED_DATA, frame.pa(), 1, Prot::RW)
        .map_err(|_| "cannot map the shared data page")?;
    let _ = shared_map.into_raw();
    CLOCK.init(ClockConfig {
        shared_data_frame: frame.into_pa(),
        frequency,
        scale: CounterScale::new(frequency),
        epoch,
    });
    let page = SHARED_DATA as *mut u8;
    // SAFETY: `SHARED_DATA` was just permanently mapped to the 4 KiB
    // `KUSER_SHARED_DATA` page above.
    let region = unsafe { memory::io::MmioRegion::<{ memory::PAGE_SIZE }>::new(page) }
        .ok_or("invalid shared data page address")?;
    let kusd = super::kuser::KuserShared::init(region);
    // All offsets below are checked against `ntkrnlmp.x64.pdb` in `nk_ntabi::pdb`
    // and verified at compile time against the 4 KiB `KUSER_SHARED_DATA` region.
    kusd.write_u32::<SHARED_TICK_MULTIPLIER>(TICK_MULTIPLIER);
    let (image_machine, native_arch, test_ret): (u16, u16, u64) = arch::KUSD_MACHINE_TUPLE;
    kusd.write_u16::<SHARED_IMAGE_NUMBER_LOW>(image_machine);
    kusd.write_u16::<SHARED_IMAGE_NUMBER_HIGH>(image_machine);
    let drive = if info.is_winpe() { b'X' } else { b'C' };
    let root_utf16: [u16; 11] = [
        u16::from(drive),
        u16::from(b':'),
        u16::from(b'\\'),
        u16::from(b'W'),
        u16::from(b'i'),
        u16::from(b'n'),
        u16::from(b'd'),
        u16::from(b'o'),
        u16::from(b'w'),
        u16::from(b's'),
        0,
    ];
    kusd.write_utf16::<SHARED_NT_SYSTEM_ROOT>(&root_utf16);
    kusd.write_u32::<SHARED_LARGE_PAGE_MINIMUM>(0x0020_0000);
    kusd.write_u32::<SHARED_NT_BUILD_NUMBER>(19045);
    kusd.write_u32::<SHARED_NT_PRODUCT_TYPE>(1);
    kusd.write_u8::<SHARED_PRODUCT_TYPE_IS_VALID>(1);
    kusd.write_u16::<SHARED_NATIVE_PROCESSOR_ARCHITECTURE>(native_arch);
    kusd.write_u32::<SHARED_NT_MAJOR_VERSION>(10);
    kusd.write_u32::<SHARED_NT_MINOR_VERSION>(0);
    // `VER_SUITE_TERMINAL (0x10) | VER_SUITE_SINGLEUSERTS (0x100)`:
    // standard Windows 10 Workstation / WinPE suite mask read by
    // `ntdll!RtlGetSuiteMask` and `winsta.dll`.
    kusd.write_u32::<SHARED_SUITE_MASK>(0x0110);
    // NXSupportPolicy = AlwaysOn (2 in bits 0..2).
    kusd.write_u8::<SHARED_MITIGATION_POLICIES>(2);
    // Non-zero `CyclesPerYield` (Windows `KiComputeCyclesPerYield`); ntdll
    // divides spin counts by this on SMP when contending on SRW/CV locks.
    kusd.write_u16::<SHARED_CYCLES_PER_YIELD>(10);
    let (phys_pages, _, _) = memory::physical_memory();
    kusd.write_u32::<SHARED_NUMBER_OF_PHYSICAL_PAGES>(
        u32::try_from(phys_pages).unwrap_or(u32::MAX),
    );
    // Match Windows 10 19045 Desktop (`0x0000_010E`, verified on the Windows 10
    // oracle): `DbgMultiSessionSku` (bit 8) tells user-mode `ntdll!RtlIsMultiSessionSku`
    // that interactive sessions use `\Sessions\<n>\Windows` (e.g. `DispBrokerPort`)
    // rather than single-session `\Sessions\<n>\BaseNamedObjects`.
    kusd.write_u32::<SHARED_DATA_FLAGS>(
        SHARED_DATA_FLAG_ELEVATION_ENABLED
            | SHARED_DATA_FLAG_VIRT_ENABLED
            | SHARED_DATA_FLAG_INSTALLER_DETECT_ENABLED
            | SHARED_DATA_FLAG_MULTI_SESSION_SKU,
    );
    kusd.write_u64::<SHARED_TEST_RET_INSTRUCTION>(test_ret);
    kusd.write_u64::<SHARED_QPC_FREQUENCY>(frequency);
    kusd.write_u32::<SHARED_SYSTEM_CALL>(0);
    kusd.write_u32::<SHARED_COOKIE>(cookie | 1);
    kusd.write_u16::<SHARED_UNPARKED_PROCESSOR_COUNT>(1);
    kusd.write_u32::<SHARED_ACTIVE_PROCESSOR_COUNT>(1);
    kusd.write_u8::<SHARED_ACTIVE_GROUP_COUNT>(1);
    kusd.write_u16::<SHARED_QPC_DATA>(0);
    arch::write_kusd_features(kusd);
    arch::write_kusd_xstate(kusd);
    update();

    let (vector, level) = arch::CLOCK;
    interrupt::register(vector, level, tick);
    start_cpu();
    kprintln!(
        "ke: time counter at {frequency} Hz, clock at 64 Hz (xstate mask={:#x}, area={}B)",
        arch::xstate_enabled_mask(),
        arch::xstate_area_size()
    );
    Ok(())
}

/// Update `KUSER_SHARED_DATA` processor and group counts once APs have come online.
pub(crate) fn update_processor_count(count: usize) {
    let active_u32 = u32::try_from(count).unwrap_or(u32::MAX);
    let unparked_u16 = u16::try_from(count).unwrap_or(u16::MAX);
    let active_groups = u8::try_from(super::smp::active_group_count()).unwrap_or(u8::MAX);
    super::kuser::KuserShared::update_processor_counts(active_u32, unparked_u16, active_groups);
}

/// The clock tick increment in 100 ns units.
pub(crate) const fn time_increment() -> u32 {
    const { assert!(TIME_INCREMENT <= u32::MAX as u64) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "TIME_INCREMENT (156_250) asserted <= u32::MAX"
    )]
    {
        TIME_INCREMENT as u32
    }
}

/// Read the monotonic performance counter relative to boot (`KeQueryPerformanceCounter`).
#[inline]
pub(crate) fn performance_counter() -> i64 {
    arch::counter().wrapping_sub(CLOCK.try_get().map_or(0, |c| c.epoch)) as i64
}

/// Update the UTC system wall clock on CPU 0 at `IPI_LEVEL` (core of `NtSetSystemTime`).
pub(crate) fn set_system_time_captured(target: u64) {
    // Serialize `BOOT_TIME` + `SHARED_SYSTEM_TIME` update on CPU 0 at
    // `IPI_LEVEL` (> `CLOCK_LEVEL`) so it never races CPU 0's `tick()`
    // `update()` or concurrent `NtSetSystemTime` callers.
    super::ipi::call_ref(
        crate::lib::kcore::topology::CpuSet::single(0),
        &target,
        |&wanted| {
            let elapsed = interrupt_time();
            let mut clock = CLOCK_LOCK.lock();
            BOOT_TIME.set(&mut clock, wanted.saturating_sub(elapsed));
            publish(SHARED_SYSTEM_TIME, wanted);
        },
    );
}

/// Read the monotonic performance counter value and its tick frequency (Hz).
pub(crate) fn read_performance_counter() -> (i64, i64) {
    let value = arch::counter().wrapping_sub(CLOCK.try_get().map_or(0, |c| c.epoch)) as i64;
    (value, frequency() as i64)
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    fn shared(offset: usize) -> u64 {
        let slot = (SHARED_DATA as *const u8)
            .wrapping_add(offset)
            .cast::<u64>();
        // SAFETY: as in `publish`; reading as a driver's inlined code does.
        unsafe { slot.read_unaligned() }
    }

    /// The counter never runs backwards, and a stall lasts at least as long
    /// as asked by it. Returns the readings taken.
    pub(crate) fn monotonic_test() -> Result<u64, &'static str> {
        let mut last = arch::counter();
        let mut readings = 0;
        let start = interrupt_time();
        while interrupt_time() - start < 500_000 {
            let now = arch::counter();
            if now < last {
                return Err("the time counter ran backwards");
            }
            last = now;
            readings += 1;
        }
        let before = interrupt_time();
        stall(2_000);
        if interrupt_time() - before < 20_000 {
            return Err("a 2 ms stall returned early");
        }
        Ok(readings)
    }

    /// The clock interrupt arrives at 64 Hz, give or take, and keeps the
    /// shared page within a tick or two of the counter. Returns the
    /// interrupts seen in a quarter of a second.
    pub(crate) fn tick_test() -> Result<u64, &'static str> {
        let taken = arch::percpu().ticks();
        let page_before = shared(SHARED_INTERRUPT_TIME);
        stall(250_000);
        let seen = arch::percpu().ticks() - taken;
        // 16 expected. Wide bounds: an emulated machine delivers them late.
        if !(8..=24).contains(&seen) {
            return Err("the clock interrupt is not near 64 Hz");
        }
        let page = shared(SHARED_INTERRUPT_TIME);
        let now = interrupt_time();
        if page > now {
            return Err("the shared page's interrupt time is ahead of the counter");
        }
        if now - page > 4 * TIME_INCREMENT {
            return Err("the shared page's interrupt time is more than four ticks stale");
        }
        if page - page_before < 2_000_000 {
            return Err("the shared page's interrupt time advanced less than 200 ms in 250 ms");
        }
        Ok(seen)
    }

    /// The three times in the shared page agree with one another, and the
    /// wall clock is later than 2020. Returns the tick count read.
    pub(crate) fn shared_page_test() -> Result<u64, &'static str> {
        // Read between two ticks. The clock interrupt, on another
        // processor, writes the three one after another, so a read may find
        // some of them a tick ahead of the others, and reading one of them
        // twice does not show it: three values that disagree are read
        // again, a little later, and only ones that never agree are wrong.
        let mut wrong = "could not read the shared page between ticks";
        for _ in 0..8 {
            let interrupt = shared(SHARED_INTERRUPT_TIME);
            let system = shared(SHARED_SYSTEM_TIME);
            let ticks = shared(SHARED_TICK_COUNT);
            if interrupt != shared(SHARED_INTERRUPT_TIME) {
                continue;
            }
            if ticks != ticks_in(interrupt) {
                wrong = "the tick count is not the interrupt time in ticks";
                stall(2_000);
                continue;
            }
            if system - interrupt != boot_time() {
                wrong = "system time is not boot time plus interrupt time";
                stall(2_000);
                continue;
            }
            // 2020-01-01, in 100 ns units since 1601.
            if system < 132_223_104_000_000_000 {
                return Err("the wall clock is earlier than 2020: firmware gave no time");
            }
            // Check static KUSER_SHARED_DATA fields and XState save/restore.
            let kusd = crate::kcore::kuser::KuserShared::get();
            let major = kusd.read_u32::<SHARED_NT_MAJOR_VERSION>();
            let build = kusd.read_u32::<SHARED_NT_BUILD_NUMBER>();
            let qpc = kusd.read_u64::<SHARED_QPC_FREQUENCY>();
            let cpus = kusd.read_u32::<SHARED_ACTIVE_PROCESSOR_COUNT>();
            let cookie = kusd.read_u32::<SHARED_COOKIE>();
            let shared_flags = kusd.read_u32::<SHARED_DATA_FLAGS>();
            let cycles_per_yield = kusd.read_u16::<SHARED_CYCLES_PER_YIELD>();
            if major != 10 || build != 19045 {
                return Err("shared page OS version mismatch");
            }
            if (shared_flags & SHARED_DATA_FLAG_MULTI_SESSION_SKU) == 0 {
                return Err("shared page SharedDataFlags missing MultiSessionSku");
            }
            if cycles_per_yield == 0 {
                return Err(
                    "shared page CyclesPerYield is zero (ntdll SRW/CV spin would divide by zero)",
                );
            }
            if qpc != frequency() {
                return Err("shared page QpcFrequency mismatch");
            }
            if cpus == 0 {
                return Err("shared page ActiveProcessorCount is zero");
            }
            if cookie == 0 {
                return Err("shared page Cookie is zero");
            }
            arch::xstate_self_test()?;
            return Ok(ticks);
        }
        Err(wrong)
    }

    /// Two seconds by NK's clock, marked on the console for the test harness,
    /// which times the marks with the host's clock: an outside check that
    /// NK's second is a second.
    pub(crate) fn host_mark_test() -> Result<u64, &'static str> {
        kprintln!("NK-CLOCK-MARK start");
        stall(2_000_000);
        kprintln!("NK-CLOCK-MARK end");
        Ok(2)
    }
}

#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
