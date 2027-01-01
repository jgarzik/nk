//! Centralized test-only kernel hooks.
//!
//! New hooks required exclusively by `kernel/selftest/` live here rather than
//! sprinkling `#[cfg(feature = "selftest")]` items across production kernel
//! subsystems. Existing subsystem-local hooks are tracked by a shrinking
//! allowlist in `tools/test_arch.py`.

#[allow(unused_imports)] // Used by x86-64-only `selftest::hardening`.
pub(crate) use crate::rt::{unwatch, watch};

/// Whether every error `IoRaiseInformationalHardError` took has been raised
/// and answered.
#[allow(dead_code)] // Used by the x86-64-only win32 GUI scenario.
pub(crate) fn hard_errors_told() -> bool {
    !crate::executive::harderror::NOTICES.lock().telling
}

/// Current number of open `WmiGuid` event blocks registered in `WMI_NOTIF`.
pub(crate) fn wmi_notif_block_count() -> usize {
    crate::io::wmi::WMI_NOTIF.lock().block_count()
}

/// Pool `(blocks, bytes)` held by the cached `NtGetMUIRegistryInfo` table and
/// `locale.nls` lookup index, which live for the boot once populated.
pub(crate) fn locale_storage() -> (usize, usize) {
    let locales = crate::executive::locale::LOCALES.lock();
    let mut blocks = 0usize;
    let mut bytes = 0usize;
    if let Some(info) = &locales.info {
        let cap = info.capacity();
        blocks += 1 + usize::from(cap != 0);
        bytes += crate::rt::TryArc::<alloc::vec::Vec<u8>>::inner_size() + cap;
    }
    if let Some(nls) = &locales.nls {
        let (nb, nbytes) = nls.storage();
        blocks += 1 + nb;
        bytes +=
            crate::rt::TryArc::<crate::lib::executive::locale::NlsIndex>::inner_size() + nbytes;
    }
    (blocks, bytes)
}

/// Run `f` with `KTHREAD.PreviousMode` lowered to `USER_MODE`, unconditionally
/// restoring the prior mode on return or SEH unwind via `ke::seh::drop_on_unwind`.
///
/// Safe because this helper can only *lower* privilege to `USER_MODE` (if the
/// caller was already in `USER_MODE`, restoring `old` leaves it in `USER_MODE`)
/// and the internal guard cannot be leaked via `core::mem::forget`.
pub(crate) fn with_user_previous_mode<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(crate::syscall::capture::PreviousMode);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: restoring prior `PreviousMode` saved in `with_user_previous_mode`.
            unsafe { crate::kcore::thread::set_previous_mode(self.0) };
        }
    }
    // SAFETY: lowering `PreviousMode` to `USER_MODE` for the duration of `f`;
    // `drop_on_unwind` restores `old` on both normal return and SEH unwind.
    let guard = Restore(unsafe {
        crate::kcore::thread::set_previous_mode(crate::syscall::capture::PreviousMode::User)
    });
    crate::kcore::seh::drop_on_unwind(guard, |_| f())
}

/// Build a minimal `UserProcessState` for selftest processes created via
/// `ps::process::create_minimal`.
#[allow(dead_code)] // Used by x86-64-only `selftest::hardening`.
pub(crate) fn minimal_user_process_state()
-> alloc::boxed::Box<crate::process::user::UserProcessState> {
    crate::process::user::UserProcessState::minimal_for_test()
}

/// Permanent GOP framebuffer console VRAM mapping metadata recorded once when
/// `FbSink` attaches (`(base_addr, total_pixels)`).
static FBCON_MAPPED_VRAM: crate::lib::kcore::BootOnce<(usize, usize)> =
    crate::lib::kcore::BootOnce::new();

/// Physical address of `loader::ZERO_FRAME`, recorded once in `loader::init`.
static ZERO_FRAME_PA: crate::lib::kcore::BootOnce<u64> = crate::lib::kcore::BootOnce::new();

/// Record the physical address of `loader::ZERO_FRAME` for selftest inspection.
pub(crate) fn note_zero_frame(pa: u64) {
    ZERO_FRAME_PA.init(pa);
}

/// Physical address of `loader::ZERO_FRAME`.
pub(crate) fn zero_frame_pa() -> crate::memory::Pa {
    crate::memory::Pa::new(*ZERO_FRAME_PA.get())
}

/// Record that the GOP framebuffer console sink attached to `kd::CONSOLE`.
pub(crate) fn record_fbcon_attached(base_addr: usize, total_pixels: usize) {
    FBCON_MAPPED_VRAM.try_init((base_addr, total_pixels)).ok();
}

/// Whether the GOP framebuffer console sink is currently attached.
pub(crate) fn fbcon_is_attached() -> bool {
    FBCON_MAPPED_VRAM.is_initialized()
}

fn fbcon_mapped_vram() -> Option<(*mut u32, usize)> {
    let &(base, total) = FBCON_MAPPED_VRAM.try_get()?;
    if base == 0 || total == 0 {
        return None;
    }
    Some((base as *mut u32, total))
}

/// Single-pass count of pixels within the top `scanlines` rows of the
/// WC-mapped GOP framebuffer matching `pixel_a` and `pixel_b` (`selftest::fbcon`).
pub(crate) fn fbcon_count_two_pixels(
    scanlines: usize,
    pixel_a: u32,
    pixel_b: u32,
) -> Option<(usize, usize)> {
    let fb = crate::executive::bootgfx::framebuffer()?;
    let (base, total) = fbcon_mapped_vram()?;
    let rows = scanlines.min(fb.height as usize);
    let width = fb.width as usize;
    let stride = fb.stride as usize;
    let mut a = 0usize;
    let mut b = 0usize;
    for y in 0..rows {
        let row_off = y * stride;
        for x in 0..width {
            let idx = row_off + x;
            if idx < total {
                // SAFETY: `base` is the 4-byte-aligned permanent WC GOP mapping
                // and `idx < total` is bounds-checked above.
                let px = unsafe { base.wrapping_add(idx).read_volatile() };
                if px == pixel_a {
                    a += 1;
                } else if px == pixel_b {
                    b += 1;
                }
            }
        }
    }
    Some((a, b))
}

/// Write a sentinel pixel into the bottom-right corner of the mapped GOP
/// framebuffer (simulating a display driver drawing while it owns the screen).
pub(crate) fn fbcon_write_corner_sentinel(pixel: u32) -> bool {
    let Some(fb) = crate::executive::bootgfx::framebuffer() else {
        return false;
    };
    let Some((base, total)) = fbcon_mapped_vram() else {
        return false;
    };
    let idx = (fb.height as usize - 1) * (fb.stride as usize) + (fb.width as usize - 1);
    if idx >= total {
        return false;
    }
    // SAFETY: `base` is the 4-byte-aligned permanent WC GOP mapping and
    // `idx < total` is bounds-checked above.
    unsafe { base.wrapping_add(idx).write_volatile(pixel) };
    true
}

/// Read the bottom-right corner pixel of the mapped GOP framebuffer.
pub(crate) fn fbcon_read_corner_pixel() -> Option<u32> {
    let fb = crate::executive::bootgfx::framebuffer()?;
    let (base, total) = fbcon_mapped_vram()?;
    let idx = (fb.height as usize - 1) * (fb.stride as usize) + (fb.width as usize - 1);
    if idx >= total {
        return None;
    }
    // SAFETY: as above.
    Some(unsafe { base.wrapping_add(idx).read_volatile() })
}

/// FNV-1a checksum of the first character row (`0..GLYPH_HEIGHT`) of VRAM so
/// `selftest::fbcon` can verify scrolling actually updated VRAM pixels.
pub(crate) fn fbcon_top_row_checksum() -> Option<u64> {
    let fb = crate::executive::bootgfx::framebuffer()?;
    let (base, total) = fbcon_mapped_vram()?;
    let rows = crate::lib::bootinfo::font8x16::GLYPH_HEIGHT.min(fb.height as usize);
    let width = fb.width as usize;
    let stride = fb.stride as usize;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for y in 0..rows {
        let row_off = y * stride;
        for x in 0..width {
            let idx = row_off + x;
            if idx < total {
                // SAFETY: as above.
                let px = unsafe { base.wrapping_add(idx).read_volatile() };
                hash ^= u64::from(px);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    Some(hash)
}

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Monotonic count of successful non-RAW volume mounts completed via
/// `io::mount::mounted_by`, used by tests to confirm a fresh remount.
static MOUNT_COUNT: AtomicU64 = AtomicU64::new(0);

/// Record a successful non-RAW filesystem mount.
pub(crate) fn note_mount() {
    MOUNT_COUNT.fetch_add(1, Ordering::Release);
}

/// Number of successful non-RAW filesystem mounts since boot.
pub(crate) fn mount_count() -> u64 {
    MOUNT_COUNT.load(Ordering::Acquire)
}

/// Fault-injection flag for `io::paging::send`: forces the next paging IRP
/// allocation to fail as if pool were exhausted.
static PAGING_FAIL_NEXT: AtomicBool = AtomicBool::new(false);

/// Have the next paging request fail for want of an IRP.
pub(crate) fn fail_next_allocation() {
    PAGING_FAIL_NEXT.store(true, Ordering::Release);
}

/// Consume the paging fault-injection flag.
pub(crate) fn take_paging_fail() -> bool {
    PAGING_FAIL_NEXT.swap(false, Ordering::AcqRel)
}

/// Last ACPI driver dispatch table address passed to `HalInitPowerManagement`
/// (observed by `hal::acpi::test`).
static ACPI_DRIVER_TABLE: AtomicUsize = AtomicUsize::new(0);

/// Record the driver table address passed to `HalInitPowerManagement`.
pub(crate) fn record_acpi_driver_table(addr: usize) {
    ACPI_DRIVER_TABLE.store(addr, Ordering::Release);
}

/// Read the last recorded ACPI driver table address.
pub(crate) fn acpi_driver_table() -> usize {
    ACPI_DRIVER_TABLE.load(Ordering::Acquire)
}

/// Swap the recorded ACPI driver table address, returning the previous value.
pub(crate) fn swap_acpi_driver_table(addr: usize) -> usize {
    ACPI_DRIVER_TABLE.swap(addr, Ordering::AcqRel)
}

/// Optional synthetic `KiUserCallbackDispatcher` address used ONLY by
/// `process::create_minimal` kernel self-tests that have no mapped `ntdll.dll`.
static TEST_CALLBACK_DISPATCHER: AtomicU64 = AtomicU64::new(0);

/// Set or clear the fallback callback dispatcher VA for minimal self-test processes.
pub(crate) fn set_test_callback_dispatcher(va: u64) {
    TEST_CALLBACK_DISPATCHER.store(va, Ordering::Release);
}

/// Read the synthetic callback dispatcher VA (or `0` when none is installed).
pub(crate) fn test_callback_dispatcher() -> u64 {
    TEST_CALLBACK_DISPATCHER.load(Ordering::Acquire)
}

/// Exception observer for Ring 3 / EL0 isolation self-tests (`selftest::user`).
static OBSERVER_ARMED: AtomicBool = AtomicBool::new(false);
static OBSERVER_CODE: AtomicU32 = AtomicU32::new(0);
static OBSERVER_PC: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO0: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO1: AtomicU64 = AtomicU64::new(0);

/// Arm or disarm the user-mode exception observer used by `user.stub`.
pub(crate) fn set_exception_observer(armed: bool) {
    if armed {
        OBSERVER_CODE.store(0, Ordering::Relaxed);
        OBSERVER_PC.store(0, Ordering::Relaxed);
        OBSERVER_INFO0.store(0, Ordering::Relaxed);
        OBSERVER_INFO1.store(0, Ordering::Relaxed);
    }
    OBSERVER_ARMED.store(armed, Ordering::Release);
}

/// Last user-mode exception recorded while the observer was armed:
/// `(code, pc, info0, info1)`.
pub(crate) fn observed_exception() -> (u32, u64, u64, u64) {
    (
        OBSERVER_CODE.load(Ordering::Acquire),
        OBSERVER_PC.load(Ordering::Acquire),
        OBSERVER_INFO0.load(Ordering::Acquire),
        OBSERVER_INFO1.load(Ordering::Acquire),
    )
}

/// If the selftest exception observer is armed, record `(code, pc, info0, info1)`,
/// disarm the observer, and return `true` so the caller terminates the thread.
pub(crate) fn capture_user_observer(code: u32, pc: u64, info0: u64, info1: u64) -> bool {
    if OBSERVER_ARMED.load(Ordering::Acquire) {
        OBSERVER_CODE.store(code, Ordering::Relaxed);
        OBSERVER_PC.store(pc, Ordering::Relaxed);
        OBSERVER_INFO0.store(info0, Ordering::Relaxed);
        OBSERVER_INFO1.store(info1, Ordering::Relaxed);
        OBSERVER_ARMED.store(false, Ordering::Release);
        true
    } else {
        false
    }
}

/// Frames allocated permanently for kernel page tables (`mm::map::Tables`),
/// subtracted from leak checks in `selftest::resources`.
static TABLE_FRAMES: AtomicU64 = AtomicU64::new(0);

/// Record one permanent kernel page-table frame allocation.
pub(crate) fn note_table_frame() {
    TABLE_FRAMES.fetch_add(1, Ordering::Relaxed);
}

/// Permanent kernel page-table frames allocated since boot.
pub(crate) fn table_frames() -> u64 {
    TABLE_FRAMES.load(Ordering::Relaxed)
}

/// Names requested via `MmGetSystemRoutineAddress` and not found.
static ABSENT_LOOKUPS: AtomicUsize = AtomicUsize::new(0);

/// Record one absent `MmGetSystemRoutineAddress` lookup.
pub(crate) fn note_absent_lookup() {
    ABSENT_LOOKUPS.fetch_add(1, Ordering::Relaxed);
}

/// Number of absent `MmGetSystemRoutineAddress` lookups since boot.
pub(crate) fn absent_lookups() -> usize {
    ABSENT_LOOKUPS.load(Ordering::Relaxed)
}

/// Registered MUP callback table address (`FsRtlRegisterMupCalls`).
static MUP_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Record the MUP callback table address passed to `FsRtlRegisterMupCalls`.
pub(crate) fn note_mup_calls(addr: usize) {
    MUP_CALLS.store(addr, Ordering::Release);
}

/// Whether `mup.sys` has registered its UNC callback table.
pub(crate) fn mup_calls_registered() -> bool {
    MUP_CALLS.load(Ordering::Acquire) != 0
}

/// Live counted threads (excluding idle and uncounted executive workers).
static THREADS: AtomicU32 = AtomicU32::new(0);
/// Live uncounted worker thread objects (for leak-check accounting).
static UNCOUNTED_OBJECTS: AtomicUsize = AtomicUsize::new(0);
/// Live uncounted worker thread stacks (for leak-check accounting).
static UNCOUNTED_STACKS: AtomicUsize = AtomicUsize::new(0);
/// In-flight uncounted worker thread lifecycle transitions and epoch.
static UNCOUNTED_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static UNCOUNTED_GEN: AtomicU64 = AtomicU64::new(0);

/// Guards an uncounted worker thread's allocation or teardown so leak checks
/// retry instead of observing intermediate pool/frame states.
pub(crate) struct UncountedTransition(bool);

impl UncountedTransition {
    pub(crate) fn begin(uncounted: bool) -> Self {
        if uncounted {
            UNCOUNTED_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
            UNCOUNTED_GEN.fetch_add(1, Ordering::SeqCst);
        }
        Self(uncounted)
    }
}

impl Drop for UncountedTransition {
    fn drop(&mut self) {
        if self.0 {
            UNCOUNTED_GEN.fetch_add(1, Ordering::SeqCst);
            UNCOUNTED_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Record a newly created thread (counted or uncounted worker).
pub(crate) fn note_thread_created(counted: bool) {
    if counted {
        THREADS.fetch_add(1, Ordering::AcqRel);
    } else {
        UNCOUNTED_OBJECTS.fetch_add(1, Ordering::AcqRel);
        UNCOUNTED_STACKS.fetch_add(1, Ordering::AcqRel);
    }
}

/// Record a thread's stack being freed (`abort_unstarted` or `after_switch`).
pub(crate) fn note_thread_stack_freed(counted: bool, decrement_counted_thread: bool) {
    if counted {
        if decrement_counted_thread {
            THREADS.fetch_sub(1, Ordering::AcqRel);
        }
    } else {
        UNCOUNTED_STACKS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Record a counted thread being buried.
pub(crate) fn note_counted_thread_buried() {
    THREADS.fetch_sub(1, Ordering::AcqRel);
}

/// Record an uncounted worker thread object being deleted.
pub(crate) fn note_uncounted_thread_deleted() {
    UNCOUNTED_OBJECTS.fetch_sub(1, Ordering::AcqRel);
}

/// Current live counted thread count.
pub(crate) fn thread_count() -> u32 {
    THREADS.load(Ordering::Acquire)
}

/// `(epoch, in_flight)` for uncounted worker thread lifecycle transitions.
pub(crate) fn uncounted_state() -> (u64, usize) {
    let in_flight = UNCOUNTED_IN_FLIGHT.load(Ordering::SeqCst);
    let epoch = UNCOUNTED_GEN.load(Ordering::SeqCst);
    (epoch, in_flight)
}

/// `(objects, stacks)` currently held by live uncounted worker threads.
pub(crate) fn uncounted_counts() -> (usize, usize) {
    (
        UNCOUNTED_OBJECTS.load(Ordering::Acquire),
        UNCOUNTED_STACKS.load(Ordering::Acquire),
    )
}

/// Breakpoint exceptions taken and resumed (observed by `arch::trap::breakpoints`).
static BREAKPOINTS: AtomicU32 = AtomicU32::new(0);
/// Set while `fp_trap_test` wants the breakpoint handler to clobber volatile FP registers.
static FP_CLOBBER: AtomicBool = AtomicBool::new(false);
/// MXCSR / FPCR observed inside the breakpoint handler during `fp_trap_test`.
static HANDLER_FP_STATE: AtomicU64 = AtomicU64::new(u64::MAX);

/// Record a resumed kernel breakpoint exception and return whether `fp_trap_test`
/// wants the handler to clobber volatile FP registers.
pub(crate) fn on_resumed_breakpoint() -> bool {
    BREAKPOINTS.fetch_add(1, Ordering::Relaxed);
    FP_CLOBBER.load(Ordering::Relaxed)
}

/// Count of resumed kernel breakpoint exceptions.
pub(crate) fn breakpoints() -> u32 {
    BREAKPOINTS.load(Ordering::Relaxed)
}

/// Enable or disable volatile FP clobbering during `fp_trap_test`.
pub(crate) fn set_fp_clobber(active: bool) {
    FP_CLOBBER.store(active, Ordering::Relaxed);
}

/// Record the MXCSR/FPCR value observed by the breakpoint handler.
pub(crate) fn record_handler_fp_state(state: u64) {
    HANDLER_FP_STATE.store(state, Ordering::Relaxed);
}

/// Read the MXCSR/FPCR value observed by the breakpoint handler.
pub(crate) fn handler_fp_state() -> u64 {
    HANDLER_FP_STATE.load(Ordering::Relaxed)
}

/// Whether `WRITE_IN_PROGRESS` is currently set on the PFN entry for `pa`.
#[allow(dead_code)] // Used by x86-64 FAT pagefile selftest.
pub(crate) fn pfn_has_write_in_progress(pa: crate::memory::Pa) -> bool {
    let mut guard = crate::memory::pfn::lock();
    crate::memory::pfn::frames(&mut guard)
        .db
        .get(pa.pfn())
        .has(crate::lib::memory::pfn::flag::WRITE_IN_PROGRESS)
}

/// Cumulative remote TLB shootdown IPIs sent through per-CPU mailboxes.
static REMOTE_TLB_IPIS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Whether hardware TLB tagging (x86-64 PCID or arm64 ASID) is active.
static TLB_ID_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Cumulative fast (NOFLUSH PCID / ASID) address-space switches.
static TLB_ID_FAST_SWITCHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Cumulative flushing PCID switches or arm64 ASID rollovers.
static TLB_ID_SLOW_SWITCHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Record `count` remote TLB shootdown IPIs dispatched via per-CPU mailboxes.
pub(crate) fn note_remote_tlb_ipis(count: u64) {
    REMOTE_TLB_IPIS.fetch_add(count, core::sync::atomic::Ordering::Relaxed);
}

/// Record whether hardware TLB address-space tagging is active on this machine.
pub(crate) fn record_tlb_id_enabled(enabled: bool) {
    TLB_ID_ENABLED.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

/// Record one hardware-tagged address-space switch (`fast = true` for PCID
/// `NOFLUSH` or non-rollover arm64 ASID switch; `false` for flushing switch/rollover).
pub(crate) fn note_tlb_id_switch(fast: bool) {
    if fast {
        TLB_ID_FAST_SWITCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    } else {
        TLB_ID_SLOW_SWITCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Cumulative count of remote TLB shootdown IPIs sent through per-CPU mailboxes.
pub(crate) fn remote_tlb_ipi_count() -> u64 {
    REMOTE_TLB_IPIS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Cumulative count of x86-64 `CR4.PGE` global TLB flushes (`0` on arm64).
pub(crate) fn global_pge_flush_count() -> u64 {
    crate::arch::global_pge_flush_count()
}

/// Hardware TLB address-space-tag stats: `(enabled, fast_switches, slow_or_rollovers)`.
pub(crate) fn tlb_id_stats() -> (bool, u64, u64) {
    (
        TLB_ID_ENABLED.load(core::sync::atomic::Ordering::Relaxed),
        TLB_ID_FAST_SWITCHES.load(core::sync::atomic::Ordering::Relaxed),
        TLB_ID_SLOW_SWITCHES.load(core::sync::atomic::Ordering::Relaxed),
    )
}

/// Draw one frame directly from the emergency paging-path frame reserve.
pub(crate) fn take_from_paging_reserve_only() -> Option<crate::memory::Pa> {
    crate::memory::pfn::take_from_paging_reserve_only().map(crate::memory::Pfn::pa)
}

/// Current number of frames held in the emergency paging-path frame reserve.
pub(crate) fn paging_frame_reserve_len() -> u64 {
    let mut g = crate::memory::pfn::lock();
    crate::memory::pfn::reserve_frame_count(&mut g)
}

/// Drain every per-CPU single-frame magazine back to the global PFN database.
pub(crate) fn drain_frame_caches() {
    crate::memory::pfn::drain_frame_caches();
}

/// Allocate `size` zeroed bytes directly from the emergency paging pool reserve.
pub(crate) fn alloc_from_paging_reserve_only(size: usize, tag: u32) -> *mut u8 {
    crate::memory::pool::alloc_from_paging_reserve_only(size, tag)
}

/// Allocate one single frame through the per-CPU magazine cache.
pub(crate) fn alloc_cached_frame() -> Option<crate::memory::Pa> {
    crate::memory::pfn::take_single_cached().map(crate::memory::Pfn::pa)
}

/// Return one unpinned single frame through the per-CPU magazine cache.
pub(crate) fn free_cached_frame(pa: crate::memory::Pa) {
    crate::memory::pfn::free_single_cached(pa.pfn());
}
