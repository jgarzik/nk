//! nkkrnl: the NK kernel.
//!
//! nkload maps this image in the high half and jumps to [`nk_entry`] on
//! the boot CPU with boot services gone, interrupts off and the direct
//! map in place. See `doc/DESIGN.md`.

#![no_std]
#![deny(deprecated)]
#![deny(clippy::cast_possible_truncation, clippy::cast_sign_loss)]

extern crate alloc;

#[macro_use]
mod debug;
mod alpc;
mod arch;
mod cache;
mod executive;
mod export;
pub(crate) mod foreign;
mod fsrtl;
mod hal;
mod io;
mod kcore;
#[path = "../lib/mod.rs"]
mod lib;
mod loader;
mod memory;
mod object;
mod pnp;
mod power;
mod process;
mod registry;
mod rt;
mod rtl;
mod security;
#[cfg(feature = "selftest")]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    clippy::multiple_unsafe_ops_per_block
)]
mod selftest;
mod syscall;
#[cfg(feature = "selftest")]
mod test;
#[cfg(feature = "selftest")]
pub mod testhooks;
mod tracing;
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
    pub fn note_zero_frame(_pa: u64) {}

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

    #[inline(always)]
    pub fn note_remote_tlb_ipis(_count: u64) {}

    #[inline(always)]
    pub fn record_tlb_id_enabled(_enabled: bool) {}

    #[inline(always)]
    pub fn note_tlb_id_switch(_fast: bool) {}
}
#[cfg(not(feature = "selftest"))]
mod test {
    //! Minimal boot-abort helper when built without `selftest`.
    use core::fmt;

    pub(crate) fn abort(stage: &str, why: fmt::Arguments<'_>) -> ! {
        crate::debug::bugcheck(format_args!("NK boot stage {stage} failed: {why}"))
    }
}
mod hwerror;
mod transaction;

use crate::lib::bootinfo::BootInfo;
pub(crate) use nk_pod::{impl_from_bytes_struct, impl_pod_struct};

/// True when the kernel is running in OS boot mode (`--no-default-features` or
/// `boot=os` on the kernel command line), rather than the boot self-test runner.
static OS_BOOT: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();

pub fn os_boot_active() -> bool {
    OS_BOOT.is_initialized()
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
    debug::console_init(info);
    hal::init(info);
    kprintln!("NK {} ({})", env!("CARGO_PKG_VERSION"), arch::NAME);
    arch::mm_init(info);
    executive::bootgfx::init(info);
    if let Err(why) = memory::init(info) {
        test::abort("mm.init", format_args!("{why}"));
    }
    executive::entropy::seed_csprng(info);
    kprintln!("memory: {} MiB free", memory::free_frame_count() * 4 / 1024);
    if let Err(why) = memory::map::init() {
        test::abort("mm.map", format_args!("{why}"));
    }
    debug::init_framebuffer();
    // SAFETY: single-threaded early boot on the System address space.
    if let Err(why) = unsafe { arch::low_half_init() } {
        test::abort("mm.low-half", format_args!("{why}"));
    }
    if let Err(why) = loader::init(info) {
        test::abort("ldr.init", format_args!("{why}"));
    }
    security::ci::init(info);

    // Leave the loader's stack, which lies in the direct map with ordinary
    // memory below it, for one with nothing mapped below.
    let Some(stack) = memory::stack::alloc() else {
        test::abort("mm.stack", format_args!("cannot allocate the boot stack"));
    };
    let bounds = kcore::smp::set_stack(0, stack);
    // SAFETY: `bounds` is a freshly allocated exclusive boot stack for CPU 0;
    // early boot is single-threaded so no concurrent interrupt uses the stack.
    unsafe { arch::set_kernel_stack(bounds) };
    // SAFETY: `bounds.top` is the top of the freshly allocated boot stack and
    // no destructors live on the loader stack being abandoned.
    unsafe { arch::switch_stack(bounds.top, on_kernel_stack, info) }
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
    object::object::init(executive::entropy::random_u64());
    kcore::thread::register_hooks(kcore::thread::ThreadHooks {
        on_create_sd: security::assign_default_sd,
        on_exit_shadow: syscall::shadow::on_thread_exit,
        on_exit_power: power::on_thread_exit,
        on_exit_io: io::irp::cancel_thread_irps,
        on_delete_security: security::impersonate::thread_deleted,
        on_delete_silo: process::silo::clear_properties,
        system_process: process::process::system_opaque,
        system_thread_priorities: process::process::system_thread_priorities,
        new_thread_id: process::process::new_thread_id,
        current_session_id: process::process::current_session_id,
        on_publish_cid: process::cid::insert_thread,
        on_remove_cid: process::cid::remove,
        process_base_priority: process::process::base_priority_opaque,
        process_add_cpu_cycles: process::process::add_cpu_cycles_opaque,
        process_page_table_root: process::process::page_table_root_opaque,
    });
    kcore::object::register_wcp_hooks(kcore::object::WcpHooks {
        set_wake_link: executive::tp::set_wcp_wake_link,
        take_wake_link: executive::tp::take_wcp_wake_link,
        fire: executive::tp::fire_wcp,
    });
    kcore::smp::register_processor_add_hooks(kcore::smp::ProcessorAddHooks {
        register: executive::callback::register_processor_add,
        unregister: executive::callback::unregister_processor_add,
    });
    kcore::thread::register_object_types();
    process::register_object_types();
    object::keyed_event::register_object_type();
    security::token::register_object_types();
    io::register_object_types();
    registry::register_object_types();
    memory::section::register_object_types();
    executive::tp::register_object_types();
    executive::callback::register_object_types();
    alpc::register_object_types();
    transaction::register_object_types();
    if let Err(why) = process::process::init(info.boot_time, info.is_winpe()) {
        test::abort("ps.process", format_args!("{why}"));
    }
    #[cfg(feature = "selftest")]
    selftest::early_panic(info);
    // What this processor is running becomes its idle thread.
    if let Err(why) = kcore::thread::init_cpu(kcore::smp::take_stack(0)) {
        test::abort("ke.thread", format_args!("{why}"));
    }
    // From here on interrupts are held back by the IRQL alone.
    // SAFETY: IDT/vectors, APIC/GIC, and idle thread are initialized; no
    // masked-IRQ guard is held.
    unsafe { arch::enable_interrupts() };
    if let Err(why) = kcore::time::init(info, executive::entropy::random_u32()) {
        test::abort("ke.time", format_args!("{why}"));
    }
    // After the clock: a unit is given a measured time to answer. Before
    // any driver: no device has a DMA adapter or a routed interrupt yet.
    hal::iommu::init(info);
    kcore::ipi::init();
    if let Err(why) = kcore::dpc::init(info) {
        test::abort("ke.dpc", format_args!("{why}"));
    }
    kcore::apc::init();
    match kcore::smp::start_all(info) {
        Ok(running) => {
            kcore::time::update_processor_count(running);
            kprintln!("ke: {running} processors running");
        }
        Err(why) => {
            // Non-fatal fallback: keep booting with whichever processors came
            // online if secondary processor bring-up fails on unusual hardware.
            let running = kcore::smp::online_count();
            kcore::time::update_processor_count(running);
            kprintln!("ke: SMP bring-up failed ({why}); continuing with {running} processor(s)");
        }
    }
    // The rest runs in a thread, at PASSIVE_LEVEL, as drivers expect of
    // whatever calls them; this context idles. Phase-1 subsystems that spawn
    // worker threads or acquire blocking PushLocks must run on a schedulable
    // thread, never on CPU 0's idle thread.
    BOOT_INFO.init(info);
    if let Err(why) = kcore::thread::create(system_thread, 0, kcore::thread::NORMAL_PRIORITY, 1) {
        test::abort("ke.thread", format_args!("{why}"));
    }
    kcore::thread::idle_loop()
}

/// Loader hand-off block published once in [`boot_main`] for [`system_thread`].
static BOOT_INFO: crate::lib::kcore::BootOnce<&'static BootInfo> =
    crate::lib::kcore::BootOnce::new();

/// The first thread: finish Phase-1 kernel initialization, start the drivers
/// that start at boot, run the OS or tests, then power off.
fn system_thread(_: usize) {
    let info = *BOOT_INFO.get();
    if let Err(why) = executive::work::init() {
        test::abort("ex.work", format_args!("{why}"));
    }
    if let Err(why) = object::init() {
        test::abort("ob", format_args!("{why}"));
    }
    if let Err(why) = transaction::init() {
        test::abort("tm", format_args!("{why}"));
    }
    tracing::trace::init();
    memory::view::init_physical_memory_section();
    if let Err(why) = executive::callback::init() {
        test::abort("ex.callback", format_args!("{why}"));
    }
    if let Err(why) = security::rm::init() {
        test::abort("se.rm", format_args!("{why}"));
    }
    if let Err(why) = power::umpo::init() {
        test::abort("po.umpo", format_args!("{why}"));
    }
    if let Err(why) = registry::init(info) {
        test::abort("cm", format_args!("{why}"));
    }
    executive::license::init();
    executive::locale::init();
    fsrtl::init();
    if let Err(why) = fsrtl::device::init_smss_event() {
        test::abort("fsrtl.smss-event", format_args!("{why:#x}"));
    }
    if let Err(why) = cache::init() {
        test::abort("cc.init", format_args!("{why}"));
    }
    if let Err(why) = memory::writer::init() {
        test::abort("mm.writer", format_args!("{why}"));
    }
    if let Err(why) = memory::trim::init() {
        test::abort("mm.trim", format_args!("{why}"));
    }
    if let Err(why) = fsrtl::overflow::init() {
        test::abort("fsrtl.overflow", format_args!("{why}"));
    }
    executive::timezone::init();
    executive::entropy::init(info);
    if let Err(why) = hal::description::publish() {
        test::abort("hal.description", format_args!("{why}"));
    }
    export::print_all();
    syscall::print_all();
    if let Err(why) = io::raw::init()
        .and_then(|()| io::wmi::init_data_device())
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
    OS_BOOT.try_init(()).ok();
    let init_path = info
        .cmdline()
        .split_ascii_whitespace()
        .find_map(|w| w.strip_prefix("init="))
        .unwrap_or("\\SystemRoot\\System32\\smss.exe");

    let (init_proc, _init_th) = match process::user::start_first(info, init_path, init_path) {
        Ok(pair) => pair,
        Err(st) => test::abort(
            "os-boot",
            format_args!("failed to start {init_path}: {:#010x}", st.as_raw()),
        ),
    };
    kprintln!("NK-OS-BOOT started {init_path}");

    // Wait until the initial process terminates (or `NtShutdownSystem` powers off).
    // SAFETY: `init_proc` is a live `EPROCESS` dispatcher object.
    unsafe { kcore::wait::wait(Some(init_proc.as_ptr().cast()), None) };
    let exit = init_proc.exit_status();
    cache::lazy::shutdown_flush();
    io::shutdown::shutdown_system();
    kprintln!("NK-OS-BOOT exit={:#010x}", exit.cast_unsigned());
    hal::power_off_or_halt()
}
