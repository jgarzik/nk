//! Diagnostics: the serial console and the panic path.

pub mod debugger;
pub mod variables;

use crate::arch::{self, Uart};
use crate::ke::{Rank, SpinLock};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use nk_bootinfo::BootInfo;

static CONSOLE: SpinLock<Option<Uart>> = SpinLock::new(Rank::Console, None);

/// When `bugcheck=halt` is passed on the kernel command line (for bare-metal
/// debugging, BOOT-2), fatal stops halt with the screen/serial preserved
/// instead of powering off immediately.
static BUGCHECK_HALT: AtomicBool = AtomicBool::new(false);

/// When `strict-svc=on` is passed on the kernel command line, an unimplemented
/// user-mode SSDT call bugchecks for bring-up instead of returning
/// `STATUS_NOT_IMPLEMENTED` (`SEC-3`).
static STRICT_SVC: AtomicBool = AtomicBool::new(false);

/// Whether unimplemented user-mode SSDT calls should bugcheck for bring-up.
pub fn strict_svc() -> bool {
    STRICT_SVC.load(Ordering::Relaxed)
}

pub fn console_init(info: &BootInfo) {
    *CONSOLE.lock() = Uart::new(info);
    variables::init(info);
    BUGCHECK_HALT.store(info.option("bugcheck") == Some("halt"), Ordering::Relaxed);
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
    TRACE_MISS.store(traced("miss"), Ordering::Relaxed);
    if info.option("dbgprint") == Some("1") || traced("dbgprint") {
        crate::rtl::print::enable_debug_print_all();
    }
    DBGPRINT_USER.store(info.option("dbgprint") == Some("user"), Ordering::Relaxed);
}

/// Enable user-mode `DbgPrintEx` (`NtQueryDebugFilterState` + `INT 2Dh`)
/// without enabling noisy kernel driver debug prints (`dbgprint=user`).
static DBGPRINT_USER: AtomicBool = AtomicBool::new(false);

/// Whether user-mode `DbgPrintEx` is unconditionally enabled.
pub fn dbgprint_user() -> bool {
    DBGPRINT_USER.load(Ordering::Relaxed)
}

/// The command line asked (`trace=miss`) for a line in the log when an open
/// or query misses (missing file, key, port, or unhandled info class).
static TRACE_MISS: AtomicBool = AtomicBool::new(false);

/// Whether missing files/keys/ports/info-classes are logged.
#[allow(dead_code)]
pub fn trace_miss() -> bool {
    TRACE_MISS.load(Ordering::Relaxed)
}

/// The command line asked (`trace=svc`) for a line in the log for every
/// Ring 3 NT system call dispatched through the SSDT.
static TRACE_SVC: AtomicBool = AtomicBool::new(false);

/// Whether Ring 3 system calls are logged.
#[allow(dead_code)]
pub fn trace_svc() -> bool {
    TRACE_SVC.load(Ordering::Relaxed)
}

/// The command line asked (`trace=mount`) for a line in the log for
/// every file system registered or unregistered, every mount request
/// and its answer, and every stream file object made.
static TRACE_MOUNT: AtomicBool = AtomicBool::new(false);

/// Whether the mount path is logged.
pub fn trace_mount() -> bool {
    TRACE_MOUNT.load(Ordering::Relaxed)
}

/// The command line asked (`trace=registry`) for a line in the log for
/// every key a driver opens and every value it reads, with the status:
/// what a driver looks for in the registry is otherwise invisible, and
/// much of bringing one up is giving it the keys Windows has.
static TRACE_REGISTRY: AtomicBool = AtomicBool::new(false);

/// Whether registry lookups are logged.
pub fn trace_registry() -> bool {
    TRACE_REGISTRY.load(Ordering::Relaxed)
}

/// The command line asked (`trace=mm`) for a line in the log for every
/// section made and deleted, view mapped and unmapped, page read in or
/// written out, and purge: what the memory manager does for a file.
/// `trace=` takes a list separated by commas.
static TRACE_MM: AtomicBool = AtomicBool::new(false);

/// Whether the memory manager's work on files is logged.
pub fn trace_mm() -> bool {
    TRACE_MM.load(Ordering::Relaxed)
}

/// The command line asked (`trace=cc`) for a line in the log for every
/// cache map made and deleted, view mapped, pin, flush and write-behind:
/// what the cache manager does for a file system.
static TRACE_CC: AtomicBool = AtomicBool::new(false);

/// Whether the cache manager's work is logged.
pub fn trace_cc() -> bool {
    TRACE_CC.load(Ordering::Relaxed)
}

/// A kernel debugger is attached and tells the kernel to go on at every
/// breakpoint: what Windows is like booted with debugging enabled and a
/// debugger answering. Set by `debug=on` on the command line.
static DEBUGGER: AtomicBool = AtomicBool::new(false);
/// The kernel's own tests are about to execute a breakpoint on purpose.
static EXPECTED_BREAKPOINT: AtomicBool = AtomicBool::new(false);

/// Whether a debugger that says go is taken to be attached.
pub fn debugger_attached() -> bool {
    DEBUGGER.load(Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
/// Say that the breakpoint about to be executed is the kernel's own.
pub fn expect_breakpoint(expected: bool) {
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
pub fn breakpoint(address: u64) -> bool {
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

struct Writer<'a>(&'a Uart);

impl fmt::Write for Writer<'_> {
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

pub fn print(args: fmt::Arguments<'_>) {
    // What the stopping processor prints, a driver's bugcheck callback
    // included, goes out whoever held the console.
    if stopping_here() {
        return print_forced(args);
    }
    if let Some(uart) = CONSOLE.lock().as_ref() {
        let _ = fmt::Write::write_fmt(&mut Writer(uart), args);
    }
}

/// Print on the way to stopping the system: the error may have struck
/// while printing, so the console is taken anyway.
fn print_forced(args: fmt::Arguments<'_>) {
    if let Some(uart) = CONSOLE.force_lock().as_ref() {
        let _ = fmt::Write::write_fmt(&mut Writer(uart), args);
    }
}

/// Print a line on the diagnostic console.
macro_rules! kprintln {
    ($($arg:tt)*) => {
        $crate::kd::print(format_args!("{}\n", format_args!($($arg)*)))
    };
}

/// The processor that is stopping the system, as its number plus one;
/// zero while nothing is.
static STOPPER: AtomicU32 = AtomicU32::new(0);

/// Bitmask of processors that have entered their stop handler and are about
/// to halt. Using a per-CPU bitmask instead of a counter prevents an x86-64
/// NMI waking a secondary CPU that already halted in `stop()` from counting
/// that CPU twice and releasing the stopper prematurely.
static STOPPED_MASK: AtomicU64 = AtomicU64::new(0);

/// Called by a non-stopping processor just before halting during system stop.
pub fn note_stopped() {
    let cpu = crate::ke::pcr::current_processor();
    if cpu < 64 {
        STOPPED_MASK.fetch_or(1u64 << cpu, Ordering::Release);
    }
}

/// Whether this processor is the one stopping the system.
fn stopping_here() -> bool {
    let stopper = STOPPER.load(Ordering::SeqCst);
    stopper != 0 && stopper == crate::ke::pcr::current_processor() + 1
}

/// Stop the system on an unrecoverable error: print `BUGCHECK: <why>` in
/// a form the boot test recognises, then power off.
pub fn bugcheck(why: fmt::Arguments<'_>) -> ! {
    stop(None, why)
}

/// Stop the system with a Windows bugcheck code and its four
/// parameters, which `KiBugCheckData` then holds for the drivers'
/// bugcheck callbacks.
pub fn bugcheck_with(data: [usize; 5], why: fmt::Arguments<'_>) -> ! {
    stop(Some(data), why)
}

/// Stop the other processors, report, call the drivers' bugcheck
/// callbacks (`ke::bugcheck`), power off. The report comes first, as
/// Windows' screen does: a callback that goes wrong cannot lose it.
fn stop(data: Option<[usize; 5]>, why: fmt::Arguments<'_>) -> ! {
    // From here this processor is where it is, and nothing interrupts.
    arch::set_irql(crate::ke::irql::HIGH_LEVEL);
    let here = crate::ke::pcr::current_processor() + 1;
    match STOPPER.compare_exchange(0, here, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => {}
        // A second error on the processor that is stopping the system,
        // in a bugcheck callback for one: the first is reported already,
        // and nothing more is called.
        Err(stopper) if stopper == here => {
            print_forced(format_args!("\na second error while stopping: {why}\n"));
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
    let me_bit = 1u64.checked_shl(here - 1).unwrap_or(0);
    let expected_mask = crate::ke::smp::online() & !me_bit;
    if expected_mask != 0 {
        arch::stop_others();
        // Wait (with a bounded spin timeout) for every other online CPU to
        // enter its stop handler before calling `force_lock()` or firmware
        // reset, so a CPU briefly inside a Band 4 lock (`MODULES`, `CONSOLE`)
        // finishes and halts cleanly.
        let mut spins = 0u32;
        while (STOPPED_MASK.load(Ordering::Acquire) & expected_mask) != expected_mask
            && spins < 5_000_000
        {
            core::hint::spin_loop();
            spins += 1;
        }
    }
    if let Some(data) = data {
        crate::ke::bugcheck::record(data);
    }
    print_forced(format_args!("\nBUGCHECK: {why}\n"));
    dump_fatal_stack();
    // SAFETY: this processor alone runs, at HIGH_LEVEL, and gets here
    // once.
    unsafe { crate::ke::bugcheck::run_callbacks() };
    if BUGCHECK_HALT.load(Ordering::Relaxed) {
        halt()
    }
    crate::hal::power_off_or_halt()
}

/// Print up to 10 resolved return addresses (`image+0xRVA`) scanned from the
/// current stack page with `prefix` (for `trace=miss` diagnostics).
#[allow(dead_code)]
pub fn dump_stack_trace(prefix: &str) {
    let sp = arch::stack_pointer();
    let start = (sp + 7) & !7;
    let end = start.saturating_add(1024);
    let mut printed = 0usize;
    let mut p = start;
    while p + 8 <= end && printed < 12 {
        // SAFETY: `p` is 8-byte aligned within the live kernel stack.
        let word = unsafe { (p as *const u64).read_volatile() };
        if word >= 0xFFFF_8000_0000_0000
            && let Some(m) = crate::ldr::module_containing(word)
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

/// Print up to 10 resolved return addresses (`image+0xRVA`) scanned from the
/// stopping processor's current stack page. Never faults and avoids printing
/// the word "BUGCHECK" so negative test judges match only the stop line.
fn dump_fatal_stack() {
    let sp = arch::stack_pointer();
    let start = (sp + 7) & !7;
    // Stay strictly within the current 4 KiB page so we cannot trigger a
    // secondary fault on an unmapped guard page.
    let end = (start & !0xFFF).saturating_add(0x1000);
    let mut printed = 0usize;
    let mut p = start;
    while p + 8 <= end && printed < 10 {
        // SAFETY: `p` is 8-byte aligned within the live current stack page.
        let word = unsafe { (p as *const u64).read_volatile() };
        if word >= 0xFFFF_8000_0000_0000
            && let Some(loc) = crate::ldr::try_locate_fatal(word)
        {
            if printed == 0 {
                print_forced(format_args!("STACK:"));
            }
            print_forced(format_args!(" {loc}"));
            printed += 1;
        }
        p += 8;
    }
    if printed > 0 {
        print_forced(format_args!("\n"));
    }
}

/// Whether the system is being stopped.
pub fn stopping() -> bool {
    STOPPER.load(Ordering::SeqCst) != 0
}

/// Report that a driver broke a rule Windows itself does not enforce.
/// The driver carries on, as it would on Windows; the test harness fails
/// any boot that prints one of these.
pub fn verify(what: fmt::Arguments<'_>) {
    print(format_args!("\nNK-VERIFY {what}\n"));
}

/// A Rust panic is a kernel bug, reported like any other fatal error.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    bugcheck(format_args!("KERNEL PANIC: {info}"))
}

/// Halt after a fatal error when even power-off is unavailable.
pub fn halt() -> ! {
    arch::halt()
}

// ---- NT debug / native console system services (`ARCH-C4`) ------------------

/// `NtDisplayString`: print a native user-mode UTF-16 message to the serial console.
///
/// # Safety
/// `string` must satisfy `PreviousMode`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn NtDisplayString(
    string: *const nk_ntabi::io::UNICODE_STRING,
) -> nk_ntabi::status::NTSTATUS {
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract; `capture_unicode_string` probes user pointers.
    let wide = match unsafe { crate::svc::capture::capture_unicode_string(string, mode) } {
        Ok(w) => w,
        Err(st) => return st,
    };
    let text: alloc::string::String = char::decode_utf16(wide.iter().copied())
        .map(|r| r.unwrap_or('?'))
        .filter(|&c| c != '\r')
        .collect();
    if !text.is_empty() {
        print(format_args!("{text}"));
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `NtDrawText`: draw native boot-time text (routed to serial console via `NtDisplayString`).
///
/// # Safety
/// `text` must satisfy `PreviousMode`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn NtDrawText(
    text: *const nk_ntabi::io::UNICODE_STRING,
) -> nk_ntabi::status::NTSTATUS {
    // SAFETY: per the contract.
    unsafe { NtDisplayString(text) }
}

/// `NtQueryDebugFilterState`: report whether debug output is enabled for
/// `(component_id, level)` via the kernel's `DbgPrintEx` filter masks.
#[allow(non_snake_case)]
pub extern "C" fn NtQueryDebugFilterState(
    component_id: u32,
    level: u32,
) -> nk_ntabi::status::NTSTATUS {
    if dbgprint_user() && crate::svc::capture::is_user(crate::svc::capture::mode()) {
        return 1;
    }
    i32::from(crate::rtl::print::debug_filter_passes(component_id, level))
}

/// `NtSetDebugFilterState`: update the kernel's `DbgPrintEx` filter mask for
/// `(component_id, level)`. User-mode callers require `SeDebugPrivilege`.
#[allow(non_snake_case)]
pub extern "C" fn NtSetDebugFilterState(
    component_id: u32,
    level: u32,
    state: u8,
) -> nk_ntabi::status::NTSTATUS {
    let mode = crate::svc::capture::mode();
    if crate::svc::capture::is_user(mode) {
        let ok = crate::se::access::SeSinglePrivilegeCheck(
            nk_ntabi::se::LUID {
                LowPart: nk_se::token::SE_DEBUG_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        );
        if ok == 0 {
            return nk_ntabi::status::STATUS_ACCESS_DENIED;
        }
    }
    crate::rtl::print::DbgSetDebugFilterState(component_id, level, state)
}

/// `NtSystemDebugControl` (slot 445, 6 args / 2 stack): no kernel debugger is
/// attached; returns `STATUS_DEBUGGER_INACTIVE`.
#[allow(non_snake_case)]
pub extern "C" fn NtSystemDebugControl(
    _command: u32,
    _input_buffer: *const core::ffi::c_void,
    _input_buffer_length: u32,
    _output_buffer: *mut core::ffi::c_void,
    _output_buffer_length: u32,
    _return_length: *mut u32,
) -> nk_ntabi::status::NTSTATUS {
    nk_ntabi::status::STATUS_DEBUGGER_INACTIVE
}
