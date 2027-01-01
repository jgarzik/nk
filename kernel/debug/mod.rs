//! Diagnostics: the multi-sink console hub (UART + GOP framebuffer) and the panic path.

pub(crate) mod calltrace;
pub(crate) mod console;
pub(crate) mod exports;
pub(crate) mod fbcon;
pub(crate) mod syscalls;
pub(crate) mod variables;

use crate::arch::{self, Uart};
use crate::kcore::{Rank, SpinLock};
use crate::lib::bootinfo::BootInfo;
use alloc::boxed::Box;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

static CONSOLE: SpinLock<console::ConsoleHub> =
    SpinLock::new(Rank::Console, console::ConsoleHub::new());

/// Lock-free copy of the boot UART used if `kd::stop()` times out waiting for
/// peer CPUs to halt (for example on arm64 when a peer has DAIF masked) so
/// fatal reporting never calls `force_lock()` while another CPU may still run.
static PANIC_UART: crate::lib::kcore::BootOnce<Uart> = crate::lib::kcore::BootOnce::new();

/// GOP framebuffer console policy parsed from `fbcon=on|off` (default: auto).
// ATOMIC(stat): boot command-line framebuffer console policy knob
static FBCON_MODE: AtomicU8 = AtomicU8::new(fbcon::Mode::Auto as u8);

/// When `bugcheck=halt` is passed on the kernel command line (for bare-metal
/// debugging), fatal stops halt with the screen/serial preserved
/// instead of powering off immediately.
// ATOMIC(stat): boot command-line bugcheck halt policy knob
static BUGCHECK_HALT: AtomicBool = AtomicBool::new(false);

/// When `strict-svc=on` is passed on the kernel command line, an unimplemented
/// user-mode SSDT call bugchecks for bring-up instead of returning
/// `STATUS_NOT_IMPLEMENTED`.
// ATOMIC(stat): boot command-line strict unimplemented-syscall policy knob
static STRICT_SVC: AtomicBool = AtomicBool::new(false);

/// Whether unimplemented user-mode SSDT calls should bugcheck for bring-up.
pub(crate) fn strict_svc() -> bool {
    STRICT_SVC.load(Ordering::Relaxed)
}

pub(crate) fn console_init(info: &BootInfo) {
    // SAFETY: `info` is the verified firmware-provided `BootInfo` from `nk_entry`.
    if let Some(uart) = unsafe { Uart::new(info) } {
        PANIC_UART.init(uart);
        CONSOLE.lock().set_uart(uart);
    }
    variables::init(info);
    BUGCHECK_HALT.store(info.option("bugcheck") == Some("halt"), Ordering::Relaxed);
    FBCON_MODE.store(
        fbcon::Mode::parse(info.option("fbcon")) as u8,
        Ordering::Relaxed,
    );
    STRICT_SVC.store(info.option("strict-svc") == Some("on"), Ordering::Relaxed);
    DEBUGGER.store(info.option("debug") == Some("on"), Ordering::Relaxed);
    let traced = |what| {
        info.option("trace")
            .is_some_and(|list| list.split(',').any(|t| t == what))
    };
    TRACE_REGISTRY.store(traced("registry"), Ordering::Relaxed);
    TRACE_MM.store(traced("mm"), Ordering::Relaxed);
    TRACE_MOUNT.store(traced("mount"), Ordering::Relaxed);
    TRACE_CC.store(traced("cc"), Ordering::Relaxed);
    TRACE_SVC.store(traced("svc"), Ordering::Relaxed);
    let mut mask = 0u32;
    if traced("miss") {
        mask |= TRACE_FLAG_MISS;
    }
    if traced("token") {
        mask |= TRACE_FLAG_TOKEN;
    }
    if traced("zw") {
        mask |= TRACE_FLAG_ZW;
    }
    if traced("lock") {
        mask |= TRACE_FLAG_LOCK;
    }
    TRACE_MASK.store(mask, Ordering::Relaxed);
    if info.option("dbgprint") == Some("1") || traced("dbgprint") {
        crate::rtl::print::enable_debug_print_all();
    }
    DBGPRINT_USER.store(info.option("dbgprint") == Some("user"), Ordering::Relaxed);
    calltrace::init(info);
}

/// Enable user-mode `DbgPrintEx` (`NtQueryDebugFilterState` + `INT 2Dh`)
/// without enabling noisy kernel driver debug prints (`dbgprint=user`).
// ATOMIC(stat): boot command-line user-mode DbgPrintEx toggle
static DBGPRINT_USER: AtomicBool = AtomicBool::new(false);

/// Whether user-mode `DbgPrintEx` is unconditionally enabled.
pub(crate) fn dbgprint_user() -> bool {
    DBGPRINT_USER.load(Ordering::Relaxed)
}

const TRACE_FLAG_MISS: u32 = 1 << 0;
const TRACE_FLAG_TOKEN: u32 = 1 << 1;
const TRACE_FLAG_ZW: u32 = 1 << 2;
const TRACE_FLAG_LOCK: u32 = 1 << 3;

/// Opt-in trace bitmask (`trace=miss`, `trace=token`, `trace=zw`,
/// `trace=lock`).
// ATOMIC(stat): boot command-line trace diagnostic bitmask
static TRACE_MASK: AtomicU32 = AtomicU32::new(0);

/// Whether missing files/keys/ports/info-classes are logged (`trace=miss`).
pub(crate) fn trace_miss() -> bool {
    (TRACE_MASK.load(Ordering::Relaxed) & TRACE_FLAG_MISS) != 0
}

/// Whether successful process primary-token opens are logged (`trace=token`).
pub(crate) fn trace_token() -> bool {
    (TRACE_MASK.load(Ordering::Relaxed) & TRACE_FLAG_TOKEN) != 0
}

/// Whether a `Zw*` service that a driver called and that failed is logged
/// (`trace=zw`): a driver that stops the system over a failed call names
/// neither the call nor its status.
pub(crate) fn trace_zw() -> bool {
    (TRACE_MASK.load(Ordering::Relaxed) & TRACE_FLAG_ZW) != 0
}

/// Whether a thread that waits long for an executive resource says who
/// owns it (`trace=lock`): a thread stuck in a driver behind a lock names
/// the thread to look at next.
pub(crate) fn trace_lock() -> bool {
    (TRACE_MASK.load(Ordering::Relaxed) & TRACE_FLAG_LOCK) != 0
}

/// The command line asked (`trace=svc`) for a line in the log for every
/// Ring 3 NT system call dispatched through the SSDT.
// ATOMIC(stat): boot command-line syscall-tracing diagnostic toggle
static TRACE_SVC: AtomicBool = AtomicBool::new(false);

/// Whether Ring 3 system calls are logged.
pub(crate) fn trace_svc() -> bool {
    TRACE_SVC.load(Ordering::Relaxed)
}

/// The command line asked (`trace=mount`) for a line in the log for
/// every file system registered or unregistered, every mount request
/// and its answer, and every stream file object made.
// ATOMIC(stat): boot command-line mount-tracing diagnostic toggle
static TRACE_MOUNT: AtomicBool = AtomicBool::new(false);

/// Whether the mount path is logged.
pub(crate) fn trace_mount() -> bool {
    TRACE_MOUNT.load(Ordering::Relaxed)
}

/// The command line asked (`trace=registry`) for a line in the log for
/// every key a driver opens and every value it reads, with the status:
/// what a driver looks for in the registry is otherwise invisible, and
/// much of bringing one up is giving it the keys Windows has.
// ATOMIC(stat): boot command-line registry-tracing diagnostic toggle
static TRACE_REGISTRY: AtomicBool = AtomicBool::new(false);

/// Whether registry lookups are logged.
pub(crate) fn trace_registry() -> bool {
    TRACE_REGISTRY.load(Ordering::Relaxed)
}

/// The command line asked (`trace=mm`) for a line in the log for every
/// section made and deleted, view mapped and unmapped, page read in or
/// written out, and purge: what the memory manager does for a file.
/// `trace=` takes a list separated by commas.
// ATOMIC(stat): boot command-line memory-manager tracing diagnostic toggle
static TRACE_MM: AtomicBool = AtomicBool::new(false);

/// Whether the memory manager's work on files is logged.
pub(crate) fn trace_mm() -> bool {
    TRACE_MM.load(Ordering::Relaxed)
}

/// The command line asked (`trace=cc`) for a line in the log for every
/// cache map made and deleted, view mapped, pin, flush and write-behind:
/// what the cache manager does for a file system.
// ATOMIC(stat): boot command-line cache-manager tracing diagnostic toggle
static TRACE_CC: AtomicBool = AtomicBool::new(false);

/// Whether the cache manager's work is logged.
pub(crate) fn trace_cc() -> bool {
    TRACE_CC.load(Ordering::Relaxed)
}

/// A kernel debugger is attached and tells the kernel to go on at every
/// breakpoint: what Windows is like booted with debugging enabled and a
/// debugger answering. Set by `debug=on` on the command line.
// ATOMIC(stat): kernel debugger attached diagnostic flag
static DEBUGGER: AtomicBool = AtomicBool::new(false);
/// The kernel's own tests are about to execute a breakpoint on purpose.
// ATOMIC(stat): expected-breakpoint diagnostic toggle for selftests
static EXPECTED_BREAKPOINT: AtomicBool = AtomicBool::new(false);

/// Whether a debugger that says go is taken to be attached.
pub(crate) fn debugger_attached() -> bool {
    DEBUGGER.load(Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
/// Say that the breakpoint about to be executed is the kernel's own.
pub(crate) fn expect_breakpoint(expected: bool) {
    EXPECTED_BREAKPOINT.store(expected, Ordering::Relaxed);
}

/// A breakpoint instruction was executed at `address`. Returns whether
/// execution is to go on past it.
///
/// A driver that executes one (`DbgBreakPoint`) gets what Windows gives
/// it. A debugger, when one is attached, is asked first and decides;
/// NK's stands for one that always says go. With no debugger the
/// breakpoint is an exception like any other, for the code's own
/// handlers, and stops the system if none takes it.
pub(crate) fn breakpoint(address: u64) -> bool {
    if EXPECTED_BREAKPOINT.load(Ordering::Relaxed) {
        return true;
    }
    if DEBUGGER.load(Ordering::Relaxed) {
        print(format_args!(
            "kd: breakpoint at {address:#018x}; the debugger says go\n"
        ));
        return true;
    }
    false
}

/// Attach the early UEFI GOP linear framebuffer sink to [`CONSOLE`] once
/// `mm::map` is available. Auto-enables when no boot UART is present, or when
/// `fbcon=on` is requested; also attaches in bugcheck-only mode when
/// `bugcheck=halt` is set (unless `fbcon=off`).
pub(crate) fn init_framebuffer() {
    let mode = fbcon::Mode::from_u8(FBCON_MODE.load(Ordering::Relaxed));
    if mode == fbcon::Mode::Off {
        CONSOLE.lock().close_early_log();
        return;
    }
    let Some(fb) = crate::executive::bootgfx::framebuffer() else {
        CONSOLE.lock().close_early_log();
        return;
    };
    let has_uart = CONSOLE.lock().has_uart();
    let normal_enabled = mode == fbcon::Mode::On || !has_uart;
    let bugcheck_enabled = normal_enabled || BUGCHECK_HALT.load(Ordering::Relaxed);
    if !normal_enabled && !bugcheck_enabled {
        CONSOLE.lock().close_early_log();
        return;
    }
    let sink = fbcon::FbSink::visible_bytes(fb)
        .and_then(|bytes| {
            let prot = crate::lib::memory::protect::protection(
                crate::lib::memory::protect::PAGE_READWRITE
                    | crate::lib::memory::protect::PAGE_WRITECOMBINE,
            )?;
            // SAFETY: `fb` came from firmware's validated GOP `BootInfo` via `bootgfx`.
            unsafe {
                crate::memory::io::IoMapping::map_device(
                    crate::memory::Pa::new(fb.phys),
                    bytes,
                    prot,
                )
            }
        })
        .and_then(|mapping| fbcon::FbSink::create(fb, mapping, normal_enabled, bugcheck_enabled));
    let Some(sink) = sink else {
        CONSOLE.lock().close_early_log();
        print(format_args!(
            "kd: gop fbcon unavailable (map/geometry failed for {}x{} stride={} phys={:#x})\n",
            fb.width, fb.height, fb.stride, fb.phys
        ));
        return;
    };
    let (cols, rows) = (sink.cols(), sink.rows());
    let (base_addr, total_pixels) = sink.mapped_info();
    let boxed: Box<dyn console::ConsoleSink> = Box::new(sink);
    let attached = CONSOLE.lock().attach_with_early_replay(boxed);
    match attached {
        Ok(()) => {
            crate::testhooks::record_fbcon_attached(base_addr, total_pixels);
            print(format_args!(
                "kd: gop fbcon attached ({cols}x{rows}, mode={}, uart={})\n",
                if normal_enabled {
                    "active"
                } else {
                    "bugcheck-only"
                },
                if has_uart { "yes" } else { "no" },
            ));
        }
        Err(_unused) => {
            CONSOLE.lock().close_early_log();
            print(format_args!(
                "kd: gop fbcon failed to attach: console hub full\n"
            ));
        }
    }
}

/// Synchronously notify attached console sinks that a display driver claimed
/// (`owned == true`) or released (`owned == false`) the boot framebuffer.
pub(crate) fn on_display_ownership_change(owned: bool) {
    CONSOLE.lock().on_display_ownership_change(owned);
}

#[allow(dead_code)]
pub(crate) fn fb_stats() -> Option<(u64, u64)> {
    CONSOLE.lock().fb_stats()
}

pub(crate) fn print(args: fmt::Arguments<'_>) {
    // What the stopping processor prints, a driver's bugcheck callback
    // included, goes out whoever held the console — using `force_lock` only
    // once all other online CPUs are confirmed stopped.
    if peers_settled_here() {
        // SAFETY: `peers_settled_here()` proves this CPU is the sole stopping
        // processor and every other online CPU has acknowledged stop.
        return unsafe { print_forced(args) };
    }
    if stopping_here() {
        return print_panic_uart(args);
    }
    CONSOLE.lock().write_fmt(args);
}

/// Emit high-volume machine-parsed lines (`NK-EXPORT` / `NK-SVC`) to the UART
/// sink only, avoiding flooding the GOP framebuffer at `HIGH_LEVEL`.
pub(crate) fn print_serial(args: fmt::Arguments<'_>) {
    if peers_settled_here() {
        // SAFETY: `peers_settled_here()` proves this CPU is the sole stopping
        // processor and every other online CPU has acknowledged stop.
        return unsafe { print_forced(args) };
    }
    if stopping_here() {
        return print_panic_uart(args);
    }
    CONSOLE.lock().write_fmt_uart_only(args);
}

/// State-free fatal UART writer used when peer CPUs have not yet settled (or
/// timed out on an architecture with maskable stop interrupts).
fn print_panic_uart(args: fmt::Arguments<'_>) {
    struct PanicUart(Uart);
    impl fmt::Write for PanicUart {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for b in s.bytes() {
                if b == b'\n' {
                    self.0.put(b'\r');
                }
                self.0.put(b);
            }
            Ok(())
        }
    }
    if let Some(&uart) = PANIC_UART.try_get() {
        fmt::Write::write_fmt(&mut PanicUart(uart), args).ok();
    }
}

/// The line of a stop's report that says whose thread stopped the system:
/// the log's `ps-new:` lines name the process. Zeros before the processor
/// has a thread. The ids are read as the line is written, so the line
/// that says why is out before the thread is looked at.
struct StoppingThread;

impl fmt::Display for StoppingThread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pid = crate::process::process::current_pid();
        let tid = crate::process::process::current_tid();
        writeln!(f, "THREAD: pid={pid} tid={tid}")
    }
}

/// Print on the way to stopping the system: the error may have struck
/// while printing, so the console is taken anyway.
///
/// # Safety
/// Caller must be the sole stopping processor in [`stop`] with every other
/// online CPU confirmed stopped.
unsafe fn print_forced(args: fmt::Arguments<'_>) {
    // SAFETY: per caller contract, all other CPUs are stopped.
    unsafe { CONSOLE.force_lock() }.write_fmt_forced(args);
}

/// Print a line on the diagnostic console.
macro_rules! kprintln {
    ($($arg:tt)*) => {
        $crate::debug::print(format_args!("{}\n", format_args!($($arg)*)))
    };
}

/// High bit set on [`STOPPER`] only once every other online processor has
/// acknowledged halt in [`STOPPED_MASK`], proving `force_lock()` is sound.
const PEERS_SETTLED_BIT: u32 = 1 << 31;

/// The processor that is stopping the system, as its number plus one (with
/// [`PEERS_SETTLED_BIT`] set once all other online CPUs are confirmed halted);
/// zero while nothing is.
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): CAS election of the single CPU performing kd::stop
static STOPPER: AtomicU32 = AtomicU32::new(0);

/// Bitmask of processors that have entered their stop handler and are about
/// to halt. Using a per-CPU bitmask instead of a counter prevents an x86-64
/// NMI waking a secondary CPU that already halted in `stop()` from counting
/// that CPU twice and releasing the stopper prematurely.
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): per-CPU halt acknowledgement bitmask for kd::stop
static STOPPED_MASK: [AtomicU64; nk_ntabi::ke::MAXIMUM_GROUPS] =
    [const { AtomicU64::new(0) }; nk_ntabi::ke::MAXIMUM_GROUPS];

/// Called by a non-stopping processor just before halting during system stop.
pub(crate) fn note_stopped() {
    let cpu = crate::kcore::pcr::current_processor() as usize;
    if let Some(slot) = STOPPED_MASK.get(cpu / 64) {
        slot.fetch_or(1u64 << (cpu % 64), Ordering::Release);
    }
}

/// Whether this processor is the one stopping the system.
fn stopping_here() -> bool {
    let stopper = STOPPER.load(Ordering::Acquire) & !PEERS_SETTLED_BIT;
    stopper != 0 && stopper == crate::kcore::pcr::current_processor() + 1
}

/// Whether this processor is the sole stopping processor AND every other online
/// processor has acknowledged stop in [`STOPPED_MASK`]. Only when this returns
/// `true` may fatal paths call `force_lock()` (`CONSOLE`, `MODULES`, `RECORDS`).
pub(crate) fn peers_settled_here() -> bool {
    let expected = (crate::kcore::pcr::current_processor() + 1) | PEERS_SETTLED_BIT;
    STOPPER.load(Ordering::Acquire) == expected
}

/// Stop the system on an unrecoverable error: print `BUGCHECK: <why>` in
/// a form the boot test recognises, then power off.
pub(crate) fn bugcheck(why: fmt::Arguments<'_>) -> ! {
    stop(None, false, why)
}

/// Stop the system on an NMI hang dump: after settling peer CPUs and printing
/// the fatal header/stack, emit a lock-free summary of live threads and their
/// wait states so a stalled guest exposes who is blocked on what.
#[allow(dead_code)]
pub(crate) fn bugcheck_hang(why: fmt::Arguments<'_>) -> ! {
    stop(None, true, why)
}

/// Stop the system with a Windows bugcheck code and its four
/// parameters, which `KiBugCheckData` then holds for the drivers'
/// bugcheck callbacks.
pub(crate) fn bugcheck_with(data: [usize; 5], why: fmt::Arguments<'_>) -> ! {
    stop(Some(data), false, why)
}

/// Stop the other processors, report, call the drivers' bugcheck
/// callbacks (`ke::bugcheck`), power off. The report comes first, as
/// Windows' screen does: a callback that goes wrong cannot lose it.
fn stop(data: Option<[usize; 5]>, dump_threads: bool, why: fmt::Arguments<'_>) -> ! {
    // From here this processor is where it is, and nothing interrupts.
    // SAFETY: fatal bugcheck stop; raising to `HIGH_LEVEL` never returns.
    unsafe { arch::set_irql(crate::kcore::irql::HIGH_LEVEL) };
    let here = crate::kcore::pcr::current_processor() + 1;
    match STOPPER.compare_exchange(0, here, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {}
        // A second error on the processor that is stopping the system,
        // in a bugcheck callback for one: the first is reported already,
        // and nothing more is called. Calling `on_bugcheck_forced()` is
        // idempotent and fault-safe, ensuring a secondary error before reclaim
        // still reaches GOP while a VRAM fault inside reclaim skips GOP.
        Err(stopper) if (stopper & !PEERS_SETTLED_BIT) == here => {
            if (stopper & PEERS_SETTLED_BIT) != 0 {
                // SAFETY: this CPU is the sole stopping processor and all other
                // online CPUs already settled before the first error report.
                unsafe { CONSOLE.force_lock() }.on_bugcheck_forced();
                // SAFETY: sole stopping CPU with all peer CPUs settled.
                unsafe {
                    print_forced(format_args!("\na second error while stopping: {why}\n"));
                }
            } else {
                print_panic_uart(format_args!("\na second error while stopping: {why}\n"));
            }
            if BUGCHECK_HALT.load(Ordering::Relaxed) {
                halt()
            }
            crate::hal::power_off_or_halt()
        }
        // One processor reports; any other that gets here just stops.
        Err(_) => {
            note_stopped();
            arch::halt();
        }
    }
    let expected = crate::kcore::smp::online_set().without((here - 1) as usize);
    let all_stopped = || {
        STOPPED_MASK
            .iter()
            .zip(expected.words())
            .all(|(s, &e)| (s.load(Ordering::Acquire) & e) == e)
    };
    let peers_settled = if !expected.is_empty() {
        arch::stop_others();
        // Wait (with a bounded spin timeout) for every other online CPU to
        // enter its stop handler before calling `force_lock()` or firmware
        // reset, so a CPU briefly inside a Band 4 lock (`MODULES`, `CONSOLE`)
        // finishes and halts cleanly.
        let mut spins = 0u32;
        while !all_stopped() && spins < 5_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        all_stopped()
    } else {
        true
    };
    if let Some(data) = data {
        crate::kcore::bugcheck::record(data);
    }
    if peers_settled {
        STOPPER.store(here | PEERS_SETTLED_BIT, Ordering::Release);
        // SAFETY: every other online CPU has acknowledged stop in
        // `STOPPED_MASK` (Acquire-synchronized with `note_stopped`).
        unsafe { CONSOLE.force_lock() }.on_bugcheck_forced();
        // SAFETY: peer CPUs settled; forced console output is exclusive to this CPU.
        unsafe { print_forced(format_args!("\nBUGCHECK: {why}\n{StoppingThread}")) };
        // SAFETY: peer CPUs settled; dumping fatal stack on stopping CPU.
        unsafe { dump_fatal_stack() };
        if dump_threads {
            // SAFETY: peer CPUs settled; dumping live thread wait states.
            unsafe { dump_hang_threads_settled() };
        }
        // SAFETY: peer CPUs settled; invoking registered bugcheck callbacks.
        unsafe { crate::kcore::bugcheck::run_callbacks() };
    } else {
        // One or more peer CPUs did not acknowledge stop within the spin
        // budget (for example on arm64 with DAIF masked). Never call
        // `force_lock()` on `CONSOLE`, `MODULES`, or `RECORDS` while another
        // CPU may still hold them; emit the stop line through the state-free
        // panic UART instead.
        print_panic_uart(format_args!(
            "\nBUGCHECK: {why}\n[kd: peer CPUs did not settle; skipped forced locks]\n"
        ));
    }
    if BUGCHECK_HALT.load(Ordering::Relaxed) {
        halt()
    }
    crate::hal::power_off_or_halt()
}

/// Print up to 10 resolved return addresses (`image+0xRVA`) scanned from the
/// current stack page with `prefix` (for `trace=miss` diagnostics).
pub(crate) fn dump_stack_trace(prefix: &str) {
    let sp = arch::stack_pointer();
    let start = (sp + 7) & !7;
    let end = start.saturating_add(1024);
    let mut printed = 0usize;
    let mut p = start;
    while p + 8 <= end && printed < 12 {
        let mut raw = [0u8; 8];
        // SAFETY: `fault_copy` stops cleanly if `p` reaches the end of the stack.
        if unsafe { crate::arch::seh::fault_copy(raw.as_mut_ptr(), p as *const u8, raw.len()) }
            .is_err()
        {
            break;
        }
        let word = u64::from_le_bytes(raw);
        if word >= 0xFFFF_8000_0000_0000
            && let Some(m) = crate::loader::module_containing(word)
        {
            let name = core::str::from_utf8(m.name()).unwrap_or("?");
            if name == "ntoskrnl.exe" {
                p += 8;
                continue;
            }
            let rva = word - m.base;
            if printed == 0 {
                print(format_args!("{prefix}:"));
            }
            print(format_args!(" {name}+{rva:#x}"));
            printed += 1;
        }
        p += 8;
    }
    if printed > 0 {
        print(format_args!("\n"));
    }
}

/// Print resolved return addresses (`image+0xRVA`) scanned from a waiting
/// thread's kernel stack, emitted as a single line so concurrent CPUs do not
/// interleave it. Includes up to 6 `ntoskrnl.exe` frames plus up to
/// `max_frames` driver frames so deep kernel frames never hide the calling
/// driver (`win32k*.sys`, `dxgkrnl.sys`, etc.).
pub(crate) fn dump_thread_stack(
    prefix: &str,
    thread: &crate::kcore::thread::Thread,
    max_frames: usize,
) {
    struct LineBuf {
        buf: [u8; 1024],
        len: usize,
    }
    impl core::fmt::Write for LineBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let avail = self.buf.len().saturating_sub(self.len);
            let n = bytes.len().min(avail);
            self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
            Ok(())
        }
    }

    if !matches!(
        thread.state(),
        nk_ntabi::thread::state::WAITING | nk_ntabi::thread::state::READY
    ) {
        return;
    }
    let (sp, limit, base, _) = thread.wait_snapshot();
    if limit == 0 || base <= limit || sp < limit || sp >= base {
        return;
    }
    let start = crate::rt::usize_from_u64((sp + 7) & !7);
    let end = crate::rt::usize_from_u64(base).min(start.saturating_add(32768));
    let mut line = LineBuf {
        buf: [0; 1024],
        len: 0,
    };
    let mut ntos_printed = 0usize;
    let mut drv_printed = 0usize;
    let mut p = start;
    while p + 8 <= end && drv_printed < max_frames {
        let mut raw = [0u8; 8];
        // SAFETY: `fault_copy` handles unmapped pages cleanly if another CPU
        // concurrently exits and frees `thread`'s kernel stack between the
        // state check above and this read; `raw` is a valid 8-byte local buffer.
        if unsafe { crate::arch::seh::fault_copy(raw.as_mut_ptr(), p as *const u8, raw.len()) }
            .is_err()
        {
            break;
        }
        let word = u64::from_le_bytes(raw);
        if word >= 0xFFFF_8000_0000_0000
            && let Some(m) = crate::loader::module_containing(word)
        {
            let name = core::str::from_utf8(m.name()).unwrap_or("?");
            if name == "ntoskrnl.exe" {
                if ntos_printed >= 6 {
                    p += 8;
                    continue;
                }
                ntos_printed += 1;
            } else {
                drv_printed += 1;
            }
            let rva = word - m.base;
            let _ = core::fmt::write(&mut line, format_args!(" {name}+{rva:#x}")).ok();
        }
        p += 8;
    }
    if ntos_printed + drv_printed > 0 {
        let text = core::str::from_utf8(&line.buf[..line.len]).unwrap_or("");
        print(format_args!("{prefix}:{text}\n"));
    }
}

/// Print the words on the stopping processor's stack that point into a
/// loaded image (`image+0xRVA`), from where it is now to the top of the
/// stack it is on: the return addresses of the stop, of the fault that
/// led to it, and of everything that was running beneath, among words
/// that are older calls' leftovers. Whoever reads the line tells the two
/// apart with the images' symbols. On a stack that is
/// not the running thread's (an interrupt stack) it reads the current
/// page only. Never faults and avoids printing the word "BUGCHECK" so
/// negative test judges match only the stop line.
///
/// # Safety
/// Caller must be the sole stopping processor in [`stop`].
unsafe fn dump_fatal_stack() {
    /// What a deep stack holds: the fault that matters can be at the far
    /// end of it, under every frame of reporting it.
    const MOST: usize = 512;
    let sp = arch::stack_pointer();
    let start = (sp + 7) & !7;
    // A thread's stack is mapped from its base to its top. Off one, stay
    // within the current 4 KiB page so the scan cannot fault on an
    // unmapped guard page.
    let end = match crate::kcore::unwind::stack_holding(start as u64) {
        Some(stack) => crate::rt::usize_from_u64(stack.top),
        None => (start & !0xFFF).saturating_add(0x1000),
    };
    let mut printed = 0usize;
    let mut p = start;
    while p + 8 <= end && printed < MOST {
        // SAFETY: `p` is 8-byte aligned within the live stack, below its top, and
        // per caller contract all other CPUs are stopped.
        let word = unsafe { core::ptr::read(p as *const u64) };
        if word >= 0xFFFF_8000_0000_0000
            // SAFETY: per caller contract, all other CPUs are stopped.
            && let Some(loc) = unsafe { crate::loader::try_locate_code_fatal(word) }
        {
            if printed == 0 {
                // SAFETY: per caller contract.
                unsafe { print_forced(format_args!("STACK:")) };
            }
            // SAFETY: per caller contract.
            unsafe { print_forced(format_args!(" {loc}")) };
            printed += 1;
        }
        p += 8;
    }
    if printed > 0 {
        // SAFETY: per caller contract, this CPU is the sole stopping processor.
        unsafe { print_forced(format_args!("\n")) };
    }
}

fn thread_state_tag(state: u8) -> &'static str {
    use nk_ntabi::thread::state as st;
    match state {
        st::INITIALIZED => "INIT",
        st::READY => "RDY",
        st::RUNNING => "RUN",
        st::TERMINATED => "TERM",
        st::WAITING => "WAIT",
        _ => "?",
    }
}

/// Emit a concise per-thread state, wait-object, and saved kernel-stack
/// summary during an NMI hang stop so timed-out boots expose blocked user and
/// system threads without acquiring contending locks or allocating.
///
/// # Safety
/// Caller must be the sole stopping processor in [`stop`] with all peer CPUs
/// halted (`peers_settled_here()`).
unsafe fn dump_hang_threads_settled() {
    const MAX_THREADS: usize = 96;
    const MAX_FRAMES: usize = 10;
    let mut emitted = 0usize;
    let mut skipped_more = 0usize;
    let mut dump_one = |pid: u64,
                        img_bytes: &[u8],
                        tid: u64,
                        thread: &crate::kcore::thread::Thread| {
        if emitted >= MAX_THREADS {
            skipped_more += 1;
            return true;
        }
        let st = thread.state();
        let tag = thread_state_tag(st);
        let prio = thread.priority();
        let (sp, limit, base, wait_obj) = thread.wait_snapshot();
        let img = core::str::from_utf8(img_bytes).unwrap_or("?");
        // SAFETY: sole stopping CPU with all peer CPUs settled.
        unsafe {
            print_forced(format_args!(
                "HANG-THREAD pid={pid} ({img}) tid={tid} state={tag} prio={prio} wait_obj={wait_obj:#x}"
            ));
        }
        if wait_obj >= 0xFFFF_8000_0000_0000 {
            let mut hdr = [0u8; 8];
            // SAFETY: `fault_copy` catches unmapped or stale pointers cleanly.
            if unsafe { crate::arch::seh::fault_copy(hdr.as_mut_ptr(), wait_obj as *const u8, 8) }
                .is_ok()
            {
                let obj_type = hdr[0];
                let sig = i32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                // SAFETY: sole stopping CPU with all peer CPUs settled.
                unsafe { print_forced(format_args!("(t={obj_type},s={sig})")) };
            }
        }
        if pid != nk_ntabi::process::SYSTEM_PROCESS_ID {
            let mut tf_ptr = 0u64;
            let tf_slot = core::ptr::from_ref(thread)
                .cast::<u8>()
                .wrapping_add(nk_ntabi::thread::TRAP_FRAME);
            // SAFETY: `fault_copy` guards against invalid pointers, and all peer CPUs are settled.
            if unsafe {
                crate::arch::seh::fault_copy(
                    core::ptr::from_mut(&mut tf_ptr).cast::<u8>(),
                    tf_slot,
                    size_of::<u64>(),
                )
            }
            .is_ok()
                // SAFETY: sole stopping CPU with all peer CPUs settled.
                && let Some((reg0, arg0, pc)) = unsafe { arch::read_trap_frame_summary(tf_ptr) }
            {
                // SAFETY: sole stopping CPU with all peer CPUs settled.
                unsafe {
                    print_forced(format_args!(" tf(svc={reg0:#x},arg0={arg0:#x},pc={pc:#x})"));
                }
            }
        }
        if matches!(
            st,
            nk_ntabi::thread::state::WAITING | nk_ntabi::thread::state::READY
        ) && limit != 0
            && base > limit
            && sp >= limit
            && sp < base
        {
            let start = crate::rt::usize_from_u64((sp + 7) & !7);
            let end = crate::rt::usize_from_u64(base).min(start.saturating_add(16384));
            let mut frames = 0usize;
            let mut p = start;
            while p + 8 <= end && frames < MAX_FRAMES {
                let mut raw = [0u8; 8];
                // SAFETY: `fault_copy` catches unmapped stack pages cleanly.
                if unsafe {
                    crate::arch::seh::fault_copy(raw.as_mut_ptr(), p as *const u8, raw.len())
                }
                .is_err()
                {
                    break;
                }
                let word = u64::from_le_bytes(raw);
                if word >= 0xFFFF_8000_0000_0000
                    // SAFETY: all peer CPUs are halted.
                    && let Some(loc) = unsafe { crate::loader::try_locate_code_fatal(word) }
                {
                    if frames == 0 {
                        // SAFETY: sole stopping CPU.
                        unsafe { print_forced(format_args!(" stack:")) };
                    }
                    // SAFETY: sole stopping CPU.
                    unsafe { print_forced(format_args!(" {loc}")) };
                    frames += 1;
                }
                p += 8;
            }
        }
        // SAFETY: sole stopping CPU.
        unsafe { print_forced(format_args!("\n")) };
        emitted += 1;
        true
    };
    // SAFETY: per caller contract, all peer CPUs are halted.
    let ok = unsafe { crate::process::cid::for_each_live_thread_settled(&mut dump_one) };
    if !ok {
        // SAFETY: sole stopping CPU.
        unsafe { print_forced(format_args!("HANG-DUMP: CID_TABLE busy, skipped\n")) };
    } else if skipped_more > 0 {
        // SAFETY: sole stopping CPU.
        unsafe {
            print_forced(format_args!(
                "HANG-DUMP: {skipped_more} additional live threads omitted\n"
            ));
        }
    }
}

/// Whether the system is being stopped.
pub(crate) fn stopping() -> bool {
    STOPPER.load(Ordering::Acquire) != 0
}

/// Report that a driver broke a rule Windows itself does not enforce.
/// The driver carries on, as it would on Windows; the test harness fails
/// any boot that prints one of these.
pub(crate) fn verify(what: fmt::Arguments<'_>) {
    print(format_args!("\nNK-VERIFY {what}\n"));
}

/// A Rust panic is a kernel bug, reported like any other fatal error.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    bugcheck(format_args!("KERNEL PANIC: {info}"))
}

/// Halt after a fatal error when even power-off is unavailable.
pub(crate) fn halt() -> ! {
    arch::halt()
}

// ---- NT debug / native console system services (`ARCH-C4`, in `syscalls`) ---
