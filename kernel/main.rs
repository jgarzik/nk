//! nkkrnl: the NK kernel.
//!
//! nkload maps this image in the high half and jumps to [`nk_entry`] on
//! the boot CPU with boot services gone, interrupts off and the direct
//! map in place. See `doc/DESIGN.md`.

#![no_std]

extern crate alloc;

#[macro_use]
mod kd;
mod alpc;
mod arch;
mod cc;
mod cm;
mod etw;
mod ex;
mod export;
mod fsrtl;
mod hal;
mod io;
mod ke;
mod ldr;
mod mm;
mod ob;
mod pnp;
mod po;
mod ps;
mod rt;
mod rtl;
mod se;
#[cfg(feature = "selftest")]
#[allow(clippy::disallowed_methods)]
mod selftest;
mod svc;
#[cfg(feature = "selftest")]
mod test;
#[cfg(feature = "selftest")]
pub mod testhooks;
#[cfg(not(feature = "selftest"))]
pub mod testhooks {
    //! Zero-cost no-op stubs when built without `selftest`.

    #[inline(always)]
    pub fn note_mount() {}

    #[inline(always)]
    pub fn take_paging_fail() -> bool {
        false
    }

    #[inline(always)]
    pub fn record_acpi_driver_table(_addr: usize) {}

    #[inline(always)]
    pub fn test_callback_dispatcher() -> u64 {
        0
    }

    #[inline(always)]
    pub fn capture_user_observer(_code: u32, _pc: u64, _info0: u64, _info1: u64) -> bool {
        false
    }

    #[inline(always)]
    pub fn record_fbcon_attached(_base_addr: usize, _total_pixels: usize) {}

    #[inline(always)]
    pub fn note_table_frame() {}

    #[inline(always)]
    pub fn note_absent_lookup() {}

    #[inline(always)]
    pub fn note_mup_calls(_addr: usize) {}

    pub struct UncountedTransition;

    impl UncountedTransition {
        #[inline(always)]
        pub fn begin(_uncounted: bool) -> Self {
            Self
        }
    }

    #[inline(always)]
    pub fn note_thread_created(_counted: bool) {}

    #[inline(always)]
    pub fn note_thread_stack_freed(_counted: bool, _decrement_counted_thread: bool) {}

    #[inline(always)]
    pub fn note_counted_thread_buried() {}

    #[inline(always)]
    pub fn note_uncounted_thread_deleted() {}

    #[inline(always)]
    pub fn on_resumed_breakpoint() -> bool {
        false
    }

    #[inline(always)]
    pub fn record_handler_fp_state(_state: u64) {}
}
#[cfg(not(feature = "selftest"))]
mod test {
    //! Minimal boot-abort helper when built without `selftest`.
    use core::fmt;

    pub fn abort(stage: &str, why: fmt::Arguments<'_>) -> ! {
        crate::kd::bugcheck(format_args!("NK boot stage {stage} failed: {why}"))
    }
}
mod tm;
mod whea;

use core::sync::atomic::{AtomicBool, Ordering};
use nk_bootinfo::BootInfo;
pub(crate) use nk_pod::impl_pod_struct;

/// True when the kernel is running in OS boot mode (`--no-default-features` or
/// `boot=os` on the kernel command line), rather than the boot self-test runner.
// ATOMIC(debt(BootOnce)): OS-boot mode flag set once at kernel entry
static OS_BOOT: AtomicBool = AtomicBool::new(false);

pub fn os_boot_active() -> bool {
    OS_BOOT.load(Ordering::Acquire)
}

/// Kernel entry point, named in `build.rs`.
///
/// # Safety
/// Called once, by nkload, with a pointer to a valid `BootInfo` in the
/// direct map.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nk_entry(info: *const BootInfo) -> ! {
    // SAFETY: nkload passes a valid, initialised BootInfo that nothing
    // else writes; it lives in loader-reserved memory for the whole run.
    let info: &'static BootInfo = unsafe { &*info };
    // First of all: the processor block is where locks and IRQL keep
    // their state, and the console takes a lock. Validate BootInfo before
    // trusting any field.
    // SAFETY: single-threaded early boot on CPU 0.
    unsafe { arch::cpu_init() };
    if !info.is_valid() {
        arch::halt();
    }
    kd::console_init(info);
    hal::init(info);
    kprintln!("NK {} ({})", env!("CARGO_PKG_VERSION"), arch::NAME);
    arch::mm_init(info);
    ex::bootgfx::init(info);
    if let Err(why) = mm::init(info) {
        test::abort("mm.init", format_args!("{why}"));
    }
    ex::entropy::seed_csprng(info);
    kprintln!("memory: {} MiB free", mm::free_frame_count() * 4 / 1024);
    if let Err(why) = mm::map::init() {
        test::abort("mm.map", format_args!("{why}"));
    }
    kd::init_framebuffer();
    // SAFETY: single-threaded early boot on the System address space.
    if let Err(why) = unsafe { arch::low_half_init() } {
        test::abort("mm.low-half", format_args!("{why}"));
    }
    if let Err(why) = ldr::init(info) {
        test::abort("ldr.init", format_args!("{why}"));
    }
    if let Err(why) = export::init() {
        test::abort("export.init", format_args!("{why}"));
    }

    // Leave the loader's stack, which lies in the direct map with ordinary
    // memory below it, for one with nothing mapped below.
    let Some(stack) = mm::stack::alloc() else {
        test::abort("mm.stack", format_args!("cannot allocate the boot stack"));
    };
    // SAFETY: `stack` is a freshly allocated exclusive boot stack; no destructors
    // live on the loader stack being abandoned.
    unsafe {
        arch::set_kernel_stack(stack.base, stack.top);
        ke::smp::set_stack(0, stack);
        arch::switch_stack(stack.top, on_kernel_stack, info)
    }
}

/// The rest of boot, on the kernel's own stack.
extern "C" fn on_kernel_stack(info: &'static BootInfo) -> ! {
    if let Err(why) = hal::platform::init(info) {
        test::abort("hal.platform", format_args!("{why}"));
    }
    hal::pci::init();
    if let Err(why) = arch::interrupts_init() {
        test::abort("hal.interrupts", format_args!("{why}"));
    }
    // Threads are objects: the object manager comes first, followed by
    // subsystem-owned ObjectType procedure registrations.
    ob::object::init(ex::entropy::random_u64());
    ke::thread::register_object_types();
    ps::register_object_types();
    se::token::register_object_types();
    io::register_object_types();
    cm::register_object_types();
    mm::section::register_object_types();
    ex::tp::register_object_types();
    alpc::register_object_types();
    tm::register_object_types();
    if let Err(why) = ps::process::init(info.boot_time, info.is_winpe()) {
        test::abort("ps.process", format_args!("{why}"));
    }
    // What this processor is running becomes its idle thread.
    if let Err(why) = ke::thread::init_cpu(ke::smp::stack_of(0)) {
        test::abort("ke.thread", format_args!("{why}"));
    }
    // From here on interrupts are held back by the IRQL alone.
    arch::enable_interrupts();
    if let Err(why) = ke::time::init(info) {
        test::abort("ke.time", format_args!("{why}"));
    }
    ke::ipi::init();
    if let Err(why) = ke::dpc::init(info) {
        test::abort("ke.dpc", format_args!("{why}"));
    }
    ke::apc::init();
    match ke::smp::start_all(info) {
        Ok(running) => {
            ke::time::update_processor_count(running);
            kprintln!("ke: {running} processors running");
        }
        Err(why) => {
            // Non-fatal BSP-only fallback: keep booting on processor 0
            // if secondary processor bring-up fails on unusual hardware.
            ke::time::update_processor_count(1);
            kprintln!("ke: SMP bring-up failed ({why}); continuing BSP-only");
        }
    }
    // The rest runs in a thread, at PASSIVE_LEVEL, as drivers expect of
    // whatever calls them; this context idles. Phase-1 subsystems that spawn
    // worker threads or acquire blocking PushLocks must run on a schedulable
    // thread, never on CPU 0's idle thread.
    let info = core::ptr::from_ref(info) as usize;
    if let Err(why) = ke::thread::create(system_thread, info, ke::thread::NORMAL_PRIORITY, 1) {
        test::abort("ke.thread", format_args!("{why}"));
    }
    ke::thread::idle_loop()
}

/// The first thread: finish Phase-1 kernel initialization, start the drivers
/// that start at boot, run the OS or tests, then power off.
fn system_thread(info: usize) {
    // SAFETY: the address of the loader's hand-off block, which lives
    // for ever and is never written.
    let info = unsafe { &*(info as *const BootInfo) };
    if let Err(why) = ex::work::init() {
        test::abort("ex.work", format_args!("{why}"));
    }
    if let Err(why) = ob::init() {
        test::abort("ob", format_args!("{why}"));
    }
    if let Err(why) = tm::init() {
        test::abort("tm", format_args!("{why}"));
    }
    etw::trace::init();
    mm::view::init_physical_memory_section();
    if let Err(why) = ex::callback::init() {
        test::abort("ex.callback", format_args!("{why}"));
    }
    if let Err(why) = se::rm::init() {
        test::abort("se.rm", format_args!("{why}"));
    }
    if let Err(why) = po::umpo::init() {
        test::abort("po.umpo", format_args!("{why}"));
    }
    if let Err(why) = cm::init(info) {
        test::abort("cm", format_args!("{why}"));
    }
    fsrtl::init();
    if let Err(why) = cc::init() {
        test::abort("cc.init", format_args!("{why}"));
    }
    if let Err(why) = mm::writer::init() {
        test::abort("mm.writer", format_args!("{why}"));
    }
    if let Err(why) = mm::trim::init() {
        test::abort("mm.trim", format_args!("{why}"));
    }
    if let Err(why) = fsrtl::overflow::init() {
        test::abort("fsrtl.overflow", format_args!("{why}"));
    }
    ex::timezone::init();
    ex::entropy::init(info);
    if let Err(why) = hal::description::publish() {
        test::abort("hal.description", format_args!("{why}"));
    }
    export::print_all();
    svc::print_all();
    if let Err(why) = io::raw::init()
        .and_then(|()| pnp::init())
        .and_then(|()| hal::bus::init())
    {
        test::abort("pnp.init", format_args!("{why}"));
    }
    // The HAL's device and its child are known before any driver starts.
    pnp::settle();
    if let Err(why) = io::service::start_boot_services(info) {
        test::abort("io.boot-start", format_args!("{why}"));
    }
    let want_os_boot = cfg!(not(feature = "selftest"))
        || info
            .cmdline()
            .split_ascii_whitespace()
            .any(|w| w == "boot=os");
    if want_os_boot {
        run_os_boot(info)
    }
    #[cfg(feature = "selftest")]
    {
        test::run_all(selftest::GROUPS, info)
    }
    #[cfg(not(feature = "selftest"))]
    {
        run_os_boot(info)
    }
}

/// Self-test-free OS boot path: launch `\SystemRoot\System32\smss.exe` (or
/// `init=<nt-path>`) via `ps::user::start_first` (which maps `\SystemRoot`
/// through `ensure_system_root`), and stay up until `NtShutdownSystem` or the
/// initial session manager exits.
fn run_os_boot(info: &BootInfo) -> ! {
    OS_BOOT.store(true, Ordering::Release);
    let init_path = info
        .cmdline()
        .split_ascii_whitespace()
        .find_map(|w| w.strip_prefix("init="))
        .unwrap_or("\\SystemRoot\\System32\\smss.exe");

    let (init_proc, _init_th) = match ps::user::start_first(info, init_path, init_path) {
        Ok(pair) => pair,
        Err(st) => test::abort(
            "os-boot",
            format_args!("failed to start {init_path}: {st:#010x}"),
        ),
    };
    kprintln!("NK-OS-BOOT started {init_path}");

    // Wait until the initial process terminates (or `NtShutdownSystem` powers off).
    // SAFETY: `init_proc` is a live `EPROCESS` dispatcher object.
    unsafe { ke::wait::wait(Some(init_proc.as_ptr().cast()), None) };
    // SAFETY: `init_proc` is live; `EXIT_STATUS` is a plain `NTSTATUS` field.
    let exit = unsafe {
        init_proc
            .as_ptr()
            .cast::<u8>()
            .add(nk_ntabi::process::EXIT_STATUS)
            .cast::<nk_ntabi::status::NTSTATUS>()
            .read()
    };
    cc::lazy::shutdown_flush();
    io::shutdown::shutdown_system();
    kprintln!("NK-OS-BOOT exit={:#010x}", exit as u32);
    hal::power_off_or_halt()
}
