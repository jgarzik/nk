//! Tests of exception dispatch and unwinding from the kernel's side.
//!
//! The frames a driver's compiled C would contribute are assembly
//! routines with real unwind information and scope tables
//! (`arch::seh_test`): a `__try`/`__except`, a `__try`/`__finally`, and
//! a function that overwrites every register a call preserves. The
//! tests stack them around NK's own frames the way driver frames lie
//! around a kernel routine that calls a driver back, raise at the top,
//! and check what ran, in what order, and what state came back.
//!
//! The same frames around bodies that fault check which processor
//! faults arrive as exceptions, with what record, and that a handler
//! which repairs the faulting code's context has it continue.

use crate::arch;
use crate::arch::seh_test::{
    Body, FAULTS, REGISTERS_LOST, SEED_SLOT, nk_seh_call, nk_seh_clobber, nk_seh_edge,
    nk_seh_finally, nk_seh_local, nk_seh_no_unwind, nk_seh_read, nk_seh_resume, nk_seh_try,
    nk_seh_write,
};
use crate::kcore::exports::{KeInitializeDpc, KeInsertQueueDpc};
use crate::kcore::seh::{self, Guard, system_service};
use crate::kcore::{irql, mutex};
use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report, Slot};
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use nk_ntabi::ke::KDPC;
use nk_ntabi::seh::EXCEPTION_POINTERS;

pub(crate) static GROUP: Group = Group {
    names: &[
        "seh.raise",
        "seh.decline",
        "seh.edge",
        "seh.finally",
        "seh.local-unwind",
        "seh.cross.region",
        "seh.cross.irql",
        "seh.cross.reference",
        "seh.cross.nested",
        "seh.fault.read",
        "seh.fault.write",
        "seh.fault.execute",
        "seh.fault.execute-null",
        "seh.fault.others",
        "seh.fault.continue",
        "seh.probe",
    ],
    run,
    manual: false,
};

/// A status of the tests' own.
pub(super) const CODE: u32 = 0xE04E_4B20;
/// `EXCEPTION_EXECUTE_HANDLER`, `EXCEPTION_CONTINUE_SEARCH`,
/// `EXCEPTION_CONTINUE_EXECUTION`. A filter told to answer the last
/// first repairs the context: see [`continue_test`].
pub(super) const ACCEPT: i32 = 1;
pub(super) const DECLINE: i32 = 0;
const CONTINUE: i32 = -1;

/// Events, in the order they happened. The low byte says more.
const FILTER: u32 = 0x100;
const FINALLY: u32 = 0x200;
const UNDO: u32 = 0x300;
/// A raise returned: never right.
const RETURNED: u32 = 0x400;

static TRACE: [AtomicU32; 8] = [const { AtomicU32::new(0) }; 8];
static EVENTS: AtomicUsize = AtomicUsize::new(0);
/// What the filter answers, by how often it has been asked.
static ANSWERS: [AtomicI32; 2] = [const { AtomicI32::new(0) }; 2];
static ASKED: AtomicUsize = AtomicUsize::new(0);
/// The code, parameter count and first two parameters of the record the
/// filter was last shown.
static SEEN_CODE: AtomicU32 = AtomicU32::new(0);
static SEEN_PARAMETERS: AtomicU32 = AtomicU32::new(0);
static SEEN_INFORMATION: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// What the filter last found where `nk_seh_try` keeps its seed, going
/// by the frame it was given.
static SEEN_SEED: AtomicU64 = AtomicU64::new(0);

fn note(event: u32) {
    let at = EVENTS.fetch_add(1, Ordering::Relaxed);
    if let Some(slot) = TRACE.get(at) {
        slot.store(event, Ordering::Relaxed);
    }
}

/// Start a test: nothing has happened, and the filter will answer
/// `answers` in turn.
pub(super) fn arm(answers: [i32; 2]) {
    EVENTS.store(0, Ordering::Relaxed);
    ASKED.store(0, Ordering::Relaxed);
    for (slot, answer) in ANSWERS.iter().zip(answers) {
        slot.store(answer, Ordering::Relaxed);
    }
}

/// Whether exactly `expected` happened, in that order.
fn happened(expected: &[u32]) -> bool {
    EVENTS.load(Ordering::Relaxed) == expected.len()
        && TRACE
            .iter()
            .zip(expected)
            .all(|(slot, event)| slot.load(Ordering::Relaxed) == *event)
}

/// The filter of `nk_seh_try`: note the record's flags, answer as told.
///
/// # Safety
/// Called by `__C_specific_handler` as a filter.
pub(crate) unsafe extern "C" fn filter(pointers: *mut EXCEPTION_POINTERS, frame: u64) -> i32 {
    // SAFETY: a filter's second argument is the frame of its function,
    // which is on the stack beneath and keeps its seed there.
    let seed = unsafe { ((frame + SEED_SLOT) as *const u64).read() };
    SEEN_SEED.store(seed, Ordering::Relaxed);
    // SAFETY: a filter's argument names the exception's record.
    let rec = unsafe { &*(*pointers).ExceptionRecord };
    let (code, flags, parameters, information) = (
        rec.ExceptionCode,
        rec.ExceptionFlags,
        rec.NumberParameters,
        rec.ExceptionInformation,
    );
    note(FILTER | flags);
    SEEN_CODE.store(code, Ordering::Relaxed);
    SEEN_PARAMETERS.store(parameters, Ordering::Relaxed);
    for (slot, value) in SEEN_INFORMATION.iter().zip(information) {
        slot.store(value, Ordering::Relaxed);
    }
    let asked = ASKED.fetch_add(1, Ordering::Relaxed);
    let answer = ANSWERS
        .get(asked)
        .map_or(DECLINE, |answer| answer.load(Ordering::Relaxed));
    if answer == CONTINUE {
        // SAFETY: a filter's argument names the context the faulting
        // code is to continue with, which is the filter's to change.
        let context = unsafe { &mut *(*pointers).ContextRecord.cast::<arch::seh::Context>() };
        arch::seh::repair(context, (&raw const REPAIRED).addr() as u64, MOVED);
    }
    answer
}

/// The `__finally` block of `nk_seh_finally`.
pub(crate) extern "C" fn finally(abnormal: u8, _frame: u64) {
    note(FINALLY | u32::from(abnormal));
}

/// A body that returns.
extern "C" fn nothing(_: usize) {}

/// Raise `code`, the way a driver calls `ExRaiseStatus`.
pub(super) extern "C" fn raise(code: usize) {
    // SAFETY: the routine takes any status.
    unsafe { arch::seh::nk_entry_ExRaiseStatus(code as i32) };
    note(RETURNED);
}

/// Raise as `ExRaiseAccessViolation` and `ExRaiseDatatypeMisalignment`
/// do: `which` picks.
extern "C" fn raise_named(which: usize) {
    if which == 0 {
        // SAFETY: the routine takes no arguments.
        unsafe { arch::seh::nk_entry_ExRaiseAccessViolation() };
    } else {
        // SAFETY: the routine takes no arguments.
        unsafe { arch::seh::nk_entry_ExRaiseDatatypeMisalignment() };
    }
    note(RETURNED);
}

/// Raise from under a frame that has changed every register a call
/// preserves.
extern "C" fn clobber_and_raise(code: usize) {
    // SAFETY: `raise` takes any argument.
    unsafe { nk_seh_clobber(raise, code) };
}

/// Raise from under a `__finally`.
extern "C" fn finally_around_raise(code: usize) {
    // SAFETY: as above.
    unsafe { nk_seh_finally(clobber_and_raise, code) };
}

/// Run `body(argument)` inside a `__try` frame seeded with `seed`.
fn try_body(body: Body, argument: usize, seed: usize) -> u64 {
    // SAFETY: the bodies of this file take any argument.
    unsafe { nk_seh_try(body, argument, seed) }
}

/// A `__try` whose filter declines, around a raise.
extern "C" fn inner_try(code: usize) {
    try_body(raise, code, 0x1111);
}

/// The seed of the `__try` that [`caught_as`] makes.
const SEED: usize = 0x4E4B_0000;

/// Run `body(argument)` inside a `__try` and require that its `__except`
/// block got control with the exception code `code` and every preserved
/// register.
fn caught_as(body: Body, argument: usize, code: u32) -> Result<(), &'static str> {
    match try_body(body, argument, SEED) as u32 {
        0 => Err("the body returned: nothing was raised, or the raise was swallowed"),
        REGISTERS_LOST => Err("the handler got control with a call-preserved register changed"),
        got if got == code => Ok(()),
        _ => Err("the handler was given another exception's code"),
    }
}

pub(super) fn caught(body: Body, argument: usize) -> Result<(), &'static str> {
    caught_as(body, argument, CODE)
}

/// For the tests of routines documented to raise: run `body(argument)`
/// inside a `__try` that takes whatever is raised, and require the
/// exception code `code`.
pub(super) fn raises(body: Body, argument: usize, code: u32) -> Result<(), &'static str> {
    arm([ACCEPT, DECLINE]);
    caught_as(body, argument, code)
}

/// A raise is offered to the filter with its record, and the handler
/// gets control with the code and the registers of its function.
fn raise_test() -> Result<(), &'static str> {
    arm([ACCEPT, DECLINE]);
    if try_body(nothing, 0, 1) != 0 || !happened(&[]) {
        return Err("a body that raises nothing did not simply return");
    }
    caught(clobber_and_raise, CODE as usize)?;
    if !happened(&[FILTER | 1]) {
        return Err("the filter was not asked exactly once, with a non-continuable record");
    }
    if SEEN_CODE.load(Ordering::Relaxed) != CODE || SEEN_PARAMETERS.load(Ordering::Relaxed) != 0 {
        return Err("the filter was shown another record");
    }
    if SEEN_SEED.load(Ordering::Relaxed) != SEED as u64 {
        return Err("the filter was not given the frame its function keeps its variables by");
    }
    // The two routines that raise a status of their own: no parameters,
    // unlike the memory fault one of them is named after.
    for (which, code) in [
        (0, seh::STATUS_ACCESS_VIOLATION),
        (1, seh::STATUS_DATATYPE_MISALIGNMENT),
    ] {
        arm([ACCEPT, DECLINE]);
        caught_as(raise_named, which, code)?;
        if !happened(&[FILTER | 1]) || SEEN_PARAMETERS.load(Ordering::Relaxed) != 0 {
            return Err("a named raise was not a non-continuable record without parameters");
        }
    }
    Ok(())
}

/// A filter that declines passes the exception to the next scope out.
fn decline_test() -> Result<(), &'static str> {
    arm([DECLINE, ACCEPT]);
    caught(inner_try, CODE as usize)?;
    if !happened(&[FILTER | 1, FILTER | 1]) {
        return Err("the inner and the outer filter were not each asked once");
    }
    Ok(())
}

/// Raise from a call at the very end of a guarded range, outside it by
/// the architecture's rule.
extern "C" fn raise_at_edge(code: usize) {
    // SAFETY: `raise` takes any argument.
    unsafe { nk_seh_edge(raise, code) };
}

/// A guarded range ends where its scope record says: a call just past
/// it is not guarded, however willing the scope's filter.
fn edge_test() -> Result<(), &'static str> {
    arm([ACCEPT, ACCEPT]);
    caught(raise_at_edge, CODE as usize)?;
    if !happened(&[FILTER | 1]) {
        return Err("a scope was asked about a call outside its range");
    }
    driver_fn_and_edge_test()
}

/// A `__finally` between the raise and the handler runs after every
/// filter and before the handler, as an abnormal termination; left by
/// falling off its `__try`, it runs as a normal one.
fn finally_test() -> Result<(), &'static str> {
    arm([ACCEPT, DECLINE]);
    caught(finally_around_raise, CODE as usize)?;
    if !happened(&[FILTER | 1, FINALLY | 1]) {
        return Err("not the filter, then the __finally block as an abnormal termination");
    }
    arm([DECLINE, DECLINE]);
    // SAFETY: `nothing` takes any argument.
    unsafe { nk_seh_finally(nothing, 0) };
    if !happened(&[FINALLY]) {
        return Err("a __finally left normally did not run once, as a normal termination");
    }
    Ok(())
}

/// A `goto` out of the inner of two nested `__try` blocks to a place
/// still inside the outer one runs the inner `__finally` alone: the
/// frame an unwind ends in is told so, and leaves only the scopes
/// between where it was and where it is to go on.
fn local_unwind_test() -> Result<(), &'static str> {
    arm([DECLINE, DECLINE]);
    // SAFETY: the routine takes no argument and returns.
    unsafe { nk_seh_local() };
    if !happened(&[FINALLY | 1]) {
        return Err("not the inner __finally alone, as an abnormal termination");
    }
    Ok(())
}

/// What the kernel's frame holds across its call into the "driver" in
/// the crossing tests.
const REGION: usize = 1;
const IRQL: usize = 2;
const REFERENCE: usize = 3;
const OUTER: usize = 4;
const NOTHING_NOOP: usize = 5;
/// Added to one of the above: the routine called does not raise.
const QUIET: usize = 0x100;

/// The reference the `REFERENCE` frame holds across its call.
static REFERENCES: AtomicU32 = AtomicU32::new(0);

/// # Safety
/// The thread is in a critical region `through_kernel` entered.
unsafe fn undo_region(_: *mut c_void) {
    note(UNDO | REGION as u32);
    mutex::leave_critical_region();
}

/// # Safety
/// # Safety
/// `through_kernel` holds a reference.
unsafe fn undo_reference(_: *mut c_void) {
    note(UNDO | REFERENCE as u32);
    REFERENCES.fetch_sub(1, Ordering::Relaxed);
}

/// # Safety
/// Callable at any time.
unsafe fn undo_outer(_: *mut c_void) {
    note(UNDO | OUTER as u32);
}

/// A kernel routine a driver calls, which calls a driver back while it
/// holds something: a critical region, as when a request is dispatched;
/// a raised IRQL, as around a routine run at `DISPATCH_LEVEL`; a
/// reference, as a queued work item holds its device; or, for `OUTER`,
/// while it calls another such routine. The driver called raises from
/// under a `__finally` of its own, unless `kind` says `QUIET`.
extern "C" fn through_kernel(kind: usize) {
    let callee: Body = if kind & QUIET != 0 {
        nothing
    } else {
        finally_around_raise
    };
    let call = |guard: &Guard, callee: Body, argument: usize| {
        // SAFETY: the bodies of this file take any argument.
        unsafe { seh::call(callee as *const () as usize, [argument, 0, 0, 0], guard) };
    };
    match kind & !QUIET {
        REGION => {
            mutex::enter_critical_region();
            let guard = Guard::Undo {
                undo: undo_region,
                context: core::ptr::null_mut(),
            };
            call(&guard, callee, CODE as usize);
            mutex::leave_critical_region();
        }
        IRQL => {
            let raised = irql::raise_to(irql::DISPATCH_LEVEL);
            struct NoteRaised {
                raised: Option<irql::Raised>,
                armed: core::cell::Cell<bool>,
            }
            impl Drop for NoteRaised {
                fn drop(&mut self) {
                    if self.armed.replace(false) {
                        note(UNDO | IRQL as u32);
                    }
                    drop(self.raised.take());
                }
            }
            seh::drop_on_unwind(
                NoteRaised {
                    raised: Some(raised),
                    armed: core::cell::Cell::new(true),
                },
                |g| {
                    call(&Guard::Nothing, callee, CODE as usize);
                    g.armed.set(false);
                },
            );
        }
        REFERENCE => {
            REFERENCES.fetch_add(1, Ordering::Relaxed);
            let guard = Guard::Undo {
                undo: undo_reference,
                context: core::ptr::null_mut(),
            };
            call(&guard, callee, CODE as usize);
            REFERENCES.fetch_sub(1, Ordering::Relaxed);
        }
        NOTHING_NOOP => {
            call(&Guard::Nothing, nothing, 0);
        }
        _ => {
            let guard = Guard::Undo {
                undo: undo_outer,
                context: core::ptr::null_mut(),
            };
            call(&guard, through_kernel, REFERENCE | kind & QUIET);
        }
    }
}

/// Invoke a no-op C-ABI routine through `seh::call(..., &Guard::Nothing)`.
pub(super) fn call_noop_nothing() {
    through_kernel(NOTHING_NOOP | QUIET);
}

/// What must hold again once a crossing is over, however it ended.
fn restored() -> Result<(), &'static str> {
    if mutex::apcs_disabled() {
        return Err("the thread is still in the kernel frame's critical region");
    }
    if irql::current() != irql::PASSIVE_LEVEL {
        // Not left raised for the tests after this one.
        crate::kcore::exports::KeLowerIrql(irql::PASSIVE_LEVEL);
        return Err("the IRQL the kernel frame raised was not put back");
    }
    if REFERENCES.swap(0, Ordering::Relaxed) != 0 {
        return Err("the kernel frame's reference was not given back exactly once");
    }
    Ok(())
}

/// An exception raised beyond a kernel frame is handled by the
/// `__try` beneath it: the filter is asked first, then the raiser's
/// `__finally` runs, then the kernel frame's undo, once, and the
/// handler gets control with its registers and the kernel's state as
/// the frame found it. A call that returns runs no undo.
fn cross_test(kind: usize) -> Result<(), &'static str> {
    arm([ACCEPT, DECLINE]);
    if try_body(through_kernel, kind | QUIET, 2) != 0 || !happened(&[]) {
        return Err("a call that returned did not simply return");
    }
    restored()?;
    arm([ACCEPT, DECLINE]);
    let handled = caught(through_kernel, kind);
    restored()?;
    handled?;
    let undone = UNDO | kind as u32;
    let expected: &[u32] = if kind == OUTER {
        &[FILTER | 1, FINALLY | 1, UNDO | REFERENCE as u32, undone]
    } else {
        &[FILTER | 1, FINALLY | 1, undone]
    };
    if !happened(expected) {
        return Err("not the filter, the raiser's __finally, then each kernel frame's undo once");
    }
    if kind == OUTER {
        // Below `DISPATCH_LEVEL`, `seh::call` / `drop_on_unwind` must not read
        // or mutate per-CPU spin-guard counters (the thread can migrate between
        // CPUs). Mask interrupts only to keep this simulation on one CPU while
        // `irql == PASSIVE_LEVEL`.
        let covered_inside = {
            let irq = crate::arch::InterruptsOff::new();
            crate::kcore::percpu::PerCpu::spin_guard_enter_masked(&irq);
            let seen = seh::drop_on_unwind((), |()| {
                let irq = crate::arch::InterruptsOff::new();
                crate::kcore::percpu::PerCpu::spin_guard_covered_masked(&irq)
            });
            crate::kcore::percpu::PerCpu::spin_guard_leave_masked(&irq);
            seen
        };
        if covered_inside != 0 {
            return Err("seh::call touched per-CPU spin_guard_covered below DISPATCH_LEVEL");
        }
    }
    // Verify `drop_on_unwind` clamps `nk_spin_covered` to `spin_guard_depth()`
    // on normal return when an inner `drop_on_unwind` owns and drops one of two
    // spin guards (`2 -> 1`).
    {
        struct TestSpinGuard;
        impl Drop for TestSpinGuard {
            fn drop(&mut self) {
                let irq = crate::arch::InterruptsOff::new();
                crate::kcore::percpu::PerCpu::spin_guard_leave_masked(&irq);
            }
        }
        let old = crate::kcore::exports::KfRaiseIrql(irql::DISPATCH_LEVEL);
        {
            let irq = crate::arch::InterruptsOff::new();
            crate::kcore::percpu::PerCpu::spin_guard_enter_masked(&irq);
        }
        let outer = TestSpinGuard;
        let covered_after = seh::drop_on_unwind(outer, |_| {
            {
                let irq = crate::arch::InterruptsOff::new();
                crate::kcore::percpu::PerCpu::spin_guard_enter_masked(&irq);
            }
            let inner = TestSpinGuard;
            seh::drop_on_unwind(inner, |_| {});
            let irq = crate::arch::InterruptsOff::new();
            crate::kcore::percpu::PerCpu::spin_guard_covered_masked(&irq)
        });
        crate::kcore::exports::KeLowerIrql(old);
        if covered_after > 1 {
            return Err(
                "seh::drop_on_unwind restored unclamped nk_spin_covered > spin_guard_depth",
            );
        }
    }
    Ok(())
}

/// An address in the lowest 64 KiB, where nothing is ever mapped.
const UNMAPPED: usize = 0x8000;

/// Read from under a frame that has changed every register a call
/// preserves.
extern "C" fn clobber_and_read(address: usize) {
    // SAFETY: the read is meant to fault.
    unsafe { nk_seh_clobber(nk_seh_read, address) };
}

/// Whether the filter was asked once, about an exception that may be
/// continued, with exactly `parameters`.
fn shown(parameters: &[u64]) -> bool {
    happened(&[FILTER])
        && SEEN_PARAMETERS.load(Ordering::Relaxed) as usize == parameters.len()
        && SEEN_INFORMATION
            .iter()
            .zip(parameters)
            .all(|(seen, wanted)| seen.load(Ordering::Relaxed) == *wanted)
}

/// A fault on the unmapped user address `address` is an access
/// violation the `__try` around it handles: it may be continued, and
/// says which kind of access it was and where.
fn fault_test(body: Body, address: usize, access: u64) -> Result<(), &'static str> {
    arm([ACCEPT, DECLINE]);
    caught_as(body, address, seh::STATUS_ACCESS_VIOLATION)?;
    if !shown(&[access, address as u64]) {
        return Err("the filter was not shown one continuable record with the access and address");
    }
    Ok(())
}

/// The architecture's other faults arrive as the exceptions Windows
/// makes of them. Returns how many kinds there are.
fn other_faults_test() -> Result<usize, &'static str> {
    for fault in FAULTS {
        arm([ACCEPT, DECLINE]);
        if let Err(why) = caught_as(fault.body, fault.argument, fault.code) {
            kprintln!("seh.fault.others: {}: {why}", fault.what);
            return Err("a fault did not arrive as its exception");
        }
        if !shown(fault.parameters) {
            kprintln!("seh.fault.others: {}", fault.what);
            return Err("a fault's record is not continuable, or has other parameters");
        }
    }
    Ok(FAULTS.len())
}

/// What the faulting read finds once its pointer is repaired.
static REPAIRED: AtomicU64 = AtomicU64::new(0x4E4B_600D);
/// How far down the repairing filter moves the stack pointer.
const MOVED: u64 = 32;
/// What the read returned, and how far the stack pointer had moved.
static READ: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Read through `address`, and note the value and where the stack
/// pointer was right after.
extern "C" fn read_and_report(address: usize) {
    let mut value = 0;
    // SAFETY: the read is meant to fault; the routine writes one word.
    let dropped = unsafe { nk_seh_resume(address, &raw mut value) };
    READ.store(value, Ordering::Relaxed);
    DROPPED.store(dropped, Ordering::Relaxed);
}

/// A filter that changes the faulting code's context and answers
/// "continue" has the code go on with the context as changed: a
/// register (the pointer, now good) and the stack pointer.
fn continue_test() -> Result<(), &'static str> {
    // Asked a second time, the filter accepts: the fault came again.
    arm([CONTINUE, ACCEPT]);
    READ.store(0, Ordering::Relaxed);
    // SAFETY: the body takes any argument.
    if unsafe { nk_seh_try(read_and_report, UNMAPPED, 5) } != 0 || !shown(&[0, UNMAPPED as u64]) {
        return Err("the code did not go on after its filter said to continue");
    }
    if READ.load(Ordering::Relaxed) != REPAIRED.load(Ordering::Relaxed) {
        return Err("the code went on without the register its filter changed");
    }
    if DROPPED.load(Ordering::Relaxed) != MOVED {
        return Err("the code went on without the stack pointer its filter changed");
    }
    Ok(())
}

/// One call of `ProbeForRead` or `ProbeForWrite`, and what must come of
/// it: the exception's code, or zero if the probe is to return, and the
/// record's parameter count.
struct Probe {
    write: bool,
    address: u64,
    length: usize,
    alignment: u32,
    code: u32,
    parameters: u32,
}

/// A kernel address, an address in the never-mapped lowest 64 KiB, the
/// same misaligned, the first address past user space, and a mapped
/// user page.
const KERNEL: u64 = 0xFFFF_F800_0000_1000;
const LOW: u64 = UNMAPPED as u64;
const ODD: u64 = LOW + 1;
const LIMIT: u64 = crate::memory::user::USER_PROBE_ADDRESS;
const MAPPED: u64 = 0x4E4D_0000_0000;

const MISALIGNED: u32 = seh::STATUS_DATATYPE_MISALIGNMENT;
const VIOLATION: u32 = seh::STATUS_ACCESS_VIOLATION;

const fn probe(
    write: bool,
    address: u64,
    length: usize,
    alignment: u32,
    code: u32,
    parameters: u32,
) -> Probe {
    Probe {
        write,
        address,
        length,
        alignment,
        code,
        parameters,
    }
}

/// What Windows 10 does, as the conformance driver `nkc-seh` recorded
/// it there. A read probe refuses an address outside user space with a
/// memory fault's access violation (two parameters); a write probe,
/// with the one `ExRaiseAccessViolation` raises (none). Alignment is
/// looked at first, nothing at all for no bytes, and only a write probe
/// touches the range.
const PROBES: &[Probe] = &[
    probe(false, KERNEL, 4, 1, VIOLATION, 2),
    probe(false, ODD, 4, 4, MISALIGNED, 0),
    probe(false, KERNEL + 1, 4, 4, MISALIGNED, 0),
    probe(false, KERNEL, 0, 1, 0, 0),
    probe(false, ODD, 0, 4, 0, 0),
    probe(false, LOW, 16, 4, 0, 0),
    probe(false, LIMIT - 16, 16, 1, 0, 0),
    probe(false, LIMIT - 16, 17, 1, VIOLATION, 2),
    probe(false, LIMIT, 1, 1, VIOLATION, 2),
    probe(true, KERNEL, 4, 1, VIOLATION, 0),
    probe(true, ODD, 4, 4, MISALIGNED, 0),
    probe(true, KERNEL, 0, 1, 0, 0),
    probe(true, LIMIT - 16, 17, 1, VIOLATION, 0),
    probe(true, LOW, 4, 4, VIOLATION, 2),
    probe(true, MAPPED + 0xFF0, 0x1000, 1, 0, 0),
    // The second page of the range is the one that is not there.
    probe(true, MAPPED + 0x1FF0, 0x20, 1, VIOLATION, 2),
];

/// Edge-case alignment probes beyond `nkc-seh` (Windows free-build mask
/// `address & (alignment.wrapping_sub(1) as usize)`): alignment `0` wraps to
/// `0xFFFF_FFFF` and raises `STATUS_DATATYPE_MISALIGNMENT` without panicking,
/// while a non-power-of-two alignment such as `12` passes when `LOW & 11 == 0`.
extern "C" fn probe_zero_align(_: usize) {
    // SAFETY: `ProbeForRead` takes any arguments.
    unsafe {
        arch::seh::nk_entry_ProbeForRead(core::ptr::without_provenance_mut(LOW as usize), 4, 0);
    }
}

extern "C" fn probe_non_pow2_aligned(_: usize) {
    // SAFETY: `ProbeForRead` takes any arguments.
    unsafe {
        arch::seh::nk_entry_ProbeForRead(core::ptr::without_provenance_mut(LOW as usize), 4, 12);
    }
}

/// Make the probe `PROBES[index]`, the way a driver calls it.
extern "C" fn probe_body(index: usize) {
    let p = &PROBES[index];
    let address = core::ptr::without_provenance_mut(p.address as usize);
    // SAFETY: the routines take any arguments.
    unsafe {
        if p.write {
            arch::seh::nk_entry_ProbeForWrite(address, p.length, p.alignment);
        } else {
            arch::seh::nk_entry_ProbeForRead(address, p.length, p.alignment);
        }
    }
}

/// `ProbeForRead` and `ProbeForWrite` return or raise as on Windows.
/// Returns how many probes were made.
fn probe_test() -> Result<usize, &'static str> {
    crate::memory::user::map_pages(MAPPED, 2).map_err(|_| "cannot map user pages")?;
    let mut verdict = Ok(PROBES.len());
    for (index, p) in PROBES.iter().enumerate() {
        arm([ACCEPT, DECLINE]);
        // SAFETY: the body takes an index into the table.
        let code = unsafe { nk_seh_try(probe_body, index, 8) } as u32;
        // A fault's exception may be continued; a raised one may not.
        let flags = u32::from(p.parameters == 0);
        let raised = p.code == 0
            || (happened(&[FILTER | flags])
                && SEEN_PARAMETERS.load(Ordering::Relaxed) == p.parameters);
        if code != p.code || !raised {
            kprintln!(
                "seh.probe: probe {index} at {:#x}: code {code:#x}, {} parameters",
                p.address,
                SEEN_PARAMETERS.load(Ordering::Relaxed)
            );
            verdict = Err("a probe did not return or raise as on Windows");
            break;
        }
    }
    crate::memory::user::unmap_pages(MAPPED, 2);
    let cases = verdict?;
    raises(probe_zero_align, 0, MISALIGNED)
        .map_err(|_| "ProbeForRead(LOW, 4, 0) did not raise STATUS_DATATYPE_MISALIGNMENT")?;
    // SAFETY: `nk_seh_try` runs `probe_non_pow2_aligned` and returns 0 if no exception is raised.
    if unsafe { nk_seh_try(probe_non_pow2_aligned, 0, 8) } != 0 {
        return Err("ProbeForRead(LOW, 4, 12) unexpectedly raised");
    }
    raises(
        mdl_nonpaged_user_map,
        0,
        nk_ntabi::status::STATUS_NOT_SUPPORTED as u32,
    )
    .map_err(|_| "MmMapLockedPagesSpecifyCache(UserMode) on nonpaged-pool MDL did not raise")?;
    smap_context_switch_test()?;
    Ok(cases + 4)
}

/// Whether hardware SMAP (x86-64) or PAN (arm64) is active on this CPU.
fn has_smap_or_pan() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::xstate::has_smap()
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::arch::cpu::has_pan()
    }
}

/// Whether supervisor user-page access is currently permitted (`RFLAGS.AC == 1`
/// on x86-64 when SMAP is active, or `PSTATE.PAN == 0` on arm64 when PAN is active).
fn user_access_enabled() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if !crate::arch::xstate::has_smap() {
            return false;
        }
        let rflags: u64;
        // SAFETY: reading `RFLAGS` has no side effects.
        unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(nomem)) };
        (rflags & (1 << 18)) != 0
    }
    #[cfg(target_arch = "aarch64")]
    {
        if !crate::arch::cpu::has_pan() {
            return false;
        }
        let pan: u64;
        // SAFETY: reading `PAN` (`s3_0_c4_c2_3`) when FEAT_PAN is present has no side effects.
        unsafe { core::arch::asm!("mrs {}, s3_0_c4_c2_3", out(reg) pan, options(nomem, nostack)) };
        (pan & (1 << 22)) == 0
    }
}

/// Verify SMAP/PAN across `seh::call` and thread context switch: a driver-role
/// callback blocks with user access enabled (`AC=1` / `PAN=0`), a peer thread
/// observes user access disabled (`AC=0` / `PAN=1`), the callback resumes with
/// user access still enabled, and NK observes it disabled after return.
fn smap_context_switch_test() -> Result<(), &'static str> {
    use crate::kcore::thread;
    use core::sync::atomic::AtomicBool;

    const VA: u64 = crate::memory::user::USER_PROBE_ADDRESS - 4 * crate::memory::PAGE_SIZE as u64;
    const MAGIC: u64 = 0x1122_3344_5566_7788;
    static ENTERED: AtomicBool = AtomicBool::new(false);
    static RESUME: AtomicBool = AtomicBool::new(false);
    static PEER_SAW_UACCESS: AtomicBool = AtomicBool::new(true);
    static MAPPED_PTR: core::sync::atomic::AtomicPtr<u64> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

    fn peer(_: usize) {
        while !ENTERED.load(Ordering::Acquire) {
            thread::yield_now();
        }
        PEER_SAW_UACCESS.store(user_access_enabled(), Ordering::Release);
        RESUME.store(true, Ordering::Release);
    }

    extern "C" fn builtin_check_uaccess(_: usize) -> usize {
        usize::from(user_access_enabled())
    }

    extern "C" fn driver_cb(va: usize) -> usize {
        let p = core::ptr::with_exposed_provenance::<u64>(va);
        MAPPED_PTR.store(p.cast_mut(), Ordering::Release);
        // SAFETY: running inside `seh::call` at `PASSIVE_LEVEL` with `AC=1` / `PAN=0`;
        // `VA` is a mapped `Prot::USER_RW` page holding `MAGIC`.
        let before = unsafe { p.read_volatile() };
        ENTERED.store(true, Ordering::Release);
        while !RESUME.load(Ordering::Acquire) {
            thread::yield_now();
        }
        // Re-entering NK thunks from driver context (AC=1 / PAN=0) must re-arm
        // SMAP/PAN for the NK thunk and restore driver AC/PAN on return.
        let nested_svc = crate::kcore::seh::system_service(user_access_enabled);
        let after_svc_still_open = !has_smap_or_pan() || user_access_enabled();
        let nested_drop = crate::kcore::seh::drop_on_unwind((), |()| user_access_enabled());
        let after_drop_still_open = !has_smap_or_pan() || user_access_enabled();
        let preserve_read = crate::kcore::seh::drop_on_unwind_preserving_user((), |()| {
            let open = !has_smap_or_pan() || user_access_enabled();
            // SAFETY: SMAP/PAN stays disarmed across `drop_on_unwind_preserving_user`
            // when entered from driver context; `p` points to mapped `USER_RW` `VA`.
            let seen = unsafe { p.read_volatile() };
            open && seen == MAGIC
        });
        let after_preserve_still_open = !has_smap_or_pan() || user_access_enabled();
        // SAFETY: `builtin_check_uaccess` is an internal NK function.
        let nested_builtin = unsafe {
            crate::kcore::seh::call(
                builtin_check_uaccess as *const () as usize,
                [0; 4],
                &crate::kcore::seh::Guard::Builtin,
            ) != 0
        };
        let after_builtin_still_open = !has_smap_or_pan() || user_access_enabled();
        // Stage 2 export-boundary primitives: arm on entry, restore below
        // DISPATCH_LEVEL, keep armed when IRQL rises to DISPATCH_LEVEL, and
        // re-open when IRQL lowers back below DISPATCH_LEVEL.
        let saved = crate::arch::smap_enter();
        let inside_export_armed = !user_access_enabled();
        crate::arch::smap_exit(saved);
        let after_export_open = !has_smap_or_pan() || user_access_enabled();

        let saved_raise = crate::arch::smap_enter();
        let prev_irql = crate::kcore::exports::KfRaiseIrql(irql::DISPATCH_LEVEL);
        crate::arch::smap_exit(saved_raise);
        let at_dispatch_armed = !user_access_enabled();

        let saved_lower = crate::arch::smap_enter();
        crate::kcore::exports::KeLowerIrql(prev_irql);
        crate::arch::smap_exit(saved_lower);
        let after_lower_open = !has_smap_or_pan() || user_access_enabled();

        // Armed `Zw*` and `nk_with_caller_context` (`ProbeForRead`) exports
        // restore driver user access on return.
        let _ = crate::syscall::zw::ZwYieldExecution();
        let after_zw_open = !has_smap_or_pan() || user_access_enabled();
        // SAFETY: `va` is a mapped user page with 8-byte alignment.
        unsafe { crate::arch::seh::nk_entry_ProbeForRead(p.cast(), 8, 8) };
        let after_probe_open = !has_smap_or_pan() || user_access_enabled();

        // SAFETY: SMAP/PAN state survived context switch and nested NK thunks.
        let after = unsafe { p.read_volatile() };
        usize::from(
            before == MAGIC
                && after == MAGIC
                && !nested_svc
                && !nested_drop
                && !nested_builtin
                && after_svc_still_open
                && after_drop_still_open
                && preserve_read
                && after_preserve_still_open
                && after_builtin_still_open
                && inside_export_armed
                && after_export_open
                && at_dispatch_armed
                && after_lower_open
                && after_zw_open
                && after_probe_open,
        )
    }

    extern "C" fn driver_dispatch_cb(_: usize) -> usize {
        let p = MAPPED_PTR.load(Ordering::Acquire);
        // SAFETY: driver callback at `DISPATCH_LEVEL` touching resident `VA`.
        let val = unsafe { p.read_volatile() };
        usize::from(val == MAGIC)
    }

    if user_access_enabled() {
        return Err("NK kernel code ran with SMAP/PAN user access enabled");
    }
    let Some(frame) = crate::memory::OwnedFrame::alloc() else {
        return Err("smap_context_switch_test: OwnedFrame::alloc failed");
    };
    let Ok(mapping) = crate::memory::map::KernelMapping::map_fixed_at(
        VA,
        frame.pa(),
        1,
        crate::lib::memory::pt::Prot::USER_RW,
    ) else {
        return Err("smap_context_switch_test: map USER_RW failed");
    };
    let res = (|| -> Result<(), &'static str> {
        let ptr =
            crate::memory::user::UserPtr::<u64>::from_u64(VA).ok_or("smap test UserPtr invalid")?;
        crate::memory::user::write_pod_user(ptr, &MAGIC)
            .map_err(|_| "smap test write_pod_user failed")?;
        ENTERED.store(false, Ordering::Release);
        RESUME.store(false, Ordering::Release);
        PEER_SAW_UACCESS.store(true, Ordering::Release);
        let threads = thread::count();
        // Pin peer to the same CPU so `thread::yield_now()` guarantees a
        // same-CPU `nk_context_switch` between the driver callback and peer.
        let cur_cpu_mask = 1u64 << crate::kcore::pcr::current_processor();
        thread::create(peer, 0, thread::NORMAL_PRIORITY, cur_cpu_mask)?;
        // SAFETY: `driver_cb` is a valid `extern "C"` test callback; no guards held.
        let ok = unsafe {
            crate::kcore::seh::call(
                driver_cb as *const () as usize,
                [VA as usize, 0, 0, 0],
                &crate::kcore::seh::Guard::Nothing,
            )
        };
        thread::settle(threads);
        if ok != 1 {
            return Err("driver callback failed SMAP/PAN context-switch or nested NK thunk check");
        }
        // Driver callbacks entered at `DISPATCH_LEVEL` (StartIo, completion,
        // DPC) must also disarm SMAP/PAN so resident locked user VAs work as on
        // Windows, re-arming SMAP/PAN when returning to NK.
        let raised = irql::raise_to(irql::DISPATCH_LEVEL);
        let (dispatch_ok, after_dispatch_uaccess) = seh::drop_on_unwind(raised, |_| {
            // SAFETY: `driver_dispatch_cb` reads resident `VA` at `DISPATCH_LEVEL`.
            let ok = unsafe {
                crate::kcore::seh::call(
                    driver_dispatch_cb as *const () as usize,
                    [VA as usize, 0, 0, 0],
                    &crate::kcore::seh::Guard::Nothing,
                )
            };
            (ok, user_access_enabled())
        });
        if dispatch_ok != 1 || after_dispatch_uaccess {
            return Err("driver callback at DISPATCH_LEVEL failed SMAP/PAN check");
        }
        if PEER_SAW_UACCESS.load(Ordering::Acquire) {
            return Err("peer thread observed SMAP/PAN user access enabled");
        }
        if user_access_enabled() {
            return Err("SMAP/PAN user access stayed enabled after seh::call returned");
        }
        if crate::kcore::seh::system_service(user_access_enabled) {
            return Err("seh::system_service ran with SMAP/PAN user access enabled");
        }
        if crate::kcore::seh::drop_on_unwind((), |()| user_access_enabled()) {
            return Err("seh::drop_on_unwind ran with SMAP/PAN user access enabled");
        }
        if crate::kcore::seh::drop_on_unwind_preserving_user((), |()| user_access_enabled()) {
            return Err("seh::drop_on_unwind_preserving_user enabled user access from NK code");
        }
        // Calling an armed IRQL-lowering export directly from NK code (outside
        // any driver `seh::call`) must keep SMAP/PAN armed after lowering back
        // below `DISPATCH_LEVEL`.
        if let Some(lower_addr) = crate::export::resolve(b"ntoskrnl.exe", b"KeLowerIrql") {
            type LowerFn = unsafe extern "C" fn(u8);
            // SAFETY: matches `KeLowerIrql` export signature.
            let ke_lower = unsafe { core::mem::transmute::<u64, LowerFn>(lower_addr) };
            let old = crate::kcore::exports::KfRaiseIrql(irql::DISPATCH_LEVEL);
            // SAFETY: paired lower restoring `old` from NK context.
            unsafe { ke_lower(old) };
            if user_access_enabled() {
                return Err("armed IRQL-lowering export disarmed SMAP/PAN for NK caller");
            }
        }
        // Verify `drop_on_unwind_preserving_user` runs its unwind cleanup with
        // SMAP/PAN re-armed when a user-memory fault unwinds out of driver context.
        struct UnwindProbe<'a> {
            dropped: &'a core::sync::atomic::AtomicBool,
            armed_in_drop: &'a core::sync::atomic::AtomicBool,
        }
        impl Drop for UnwindProbe<'_> {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
                self.armed_in_drop
                    .store(!user_access_enabled(), Ordering::Release);
            }
        }
        /// # Safety
        /// `ctx` points to a live `(&AtomicBool, &AtomicBool)` pair.
        unsafe extern "C" fn fault_preserving(ctx: usize) {
            // SAFETY: caller passes a valid pointer to `pair`.
            let (dropped, armed) = unsafe {
                &*(ctx as *const (
                    &core::sync::atomic::AtomicBool,
                    &core::sync::atomic::AtomicBool,
                ))
            };
            crate::kcore::seh::drop_on_unwind_preserving_user(
                UnwindProbe {
                    dropped,
                    armed_in_drop: armed,
                },
                |_| {
                    // Fault on an unmapped user page to unwind through `Undo`.
                    // SAFETY: intentional access violation caught by `nk_seh_try`.
                    unsafe { (0x0000_0000_0001_0000usize as *const u64).read_volatile() };
                },
            );
        }
        extern "C" fn driver_try_preserve(pair_addr: usize) -> usize {
            arm([ACCEPT, DECLINE]);
            // SAFETY: `nk_seh_try` catches the fault raised inside `fault_preserving`.
            usize::from(
                unsafe { nk_seh_try(fault_preserving, pair_addr, 0x5A5A) } as u32
                    == nk_ntabi::status::STATUS_ACCESS_VIOLATION.cast_unsigned(),
            )
        }
        let probe_dropped = core::sync::atomic::AtomicBool::new(false);
        let probe_armed = core::sync::atomic::AtomicBool::new(false);
        let pair = (&probe_dropped, &probe_armed);
        // SAFETY: `driver_try_preserve` runs in driver context and catches its own fault.
        let caught = unsafe {
            crate::kcore::seh::call(
                driver_try_preserve as *const () as usize,
                [core::ptr::from_ref(&pair).addr(), 0, 0, 0],
                &crate::kcore::seh::Guard::Nothing,
            )
        };
        if caught != 1
            || !probe_dropped.load(Ordering::Acquire)
            || !probe_armed.load(Ordering::Acquire)
            || user_access_enabled()
        {
            return Err("drop_on_unwind_preserving_user unwind failed SMAP/PAN or drop check");
        }
        /// # Safety
        /// No-op test unwind callback.
        unsafe fn noop_undo(_: *mut core::ffi::c_void) {}
        // SAFETY: `noop_undo` is a valid no-op unwind callback.
        if unsafe {
            crate::kcore::seh::with_undo(noop_undo, core::ptr::null_mut(), user_access_enabled)
        } {
            return Err("seh::with_undo ran with SMAP/PAN user access enabled");
        }
        Ok(())
    })();
    drop(mapping);
    drop(frame);
    res
}

/// Calling `MmMapLockedPagesSpecifyCache(..., UserMode, ...)` on an MDL built
/// over nonpaged pool must raise `STATUS_NOT_SUPPORTED` instead of returning
/// the kernel `MappedSystemVa`.
extern "C" fn mdl_nonpaged_user_map(_: usize) {
    let mut dummy = 0u64;
    let mut mdl = nk_ntabi::io::MDL {
        Next: core::ptr::null_mut(),
        Size: core::mem::size_of::<nk_ntabi::io::MDL>() as i16,
        MdlFlags: nk_ntabi::io::MDL_SOURCE_IS_NONPAGED_POOL,
        AllocationProcessorNumber: 0,
        Reserved: 0,
        Process: core::ptr::null_mut(),
        MappedSystemVa: (&raw mut dummy).cast(),
        StartVa: (&raw mut dummy).cast(),
        ByteCount: 8,
        ByteOffset: 0,
    };
    // SAFETY: `mdl` is a live stack MDL; `UserMode` must raise `STATUS_NOT_SUPPORTED`.
    let _ = unsafe {
        crate::io::exports::MmMapLockedPagesSpecifyCache(
            &raw mut mdl,
            nk_ntabi::io::USER_MODE,
            1,
            core::ptr::null_mut(),
            0,
            0,
        )
    };
}

/// Raise [`CODE`] directly via `ExRaiseStatus` (used by `neg.seh-raise-guard`).
pub(super) fn raise_test_code() {
    clobber_and_raise(CODE as usize);
}

/// Verify typed `DriverFn::call` for 5..=10 arguments (`dispatch_many` ABI on
/// both x86-64 and aarch64), `MmMapMdl` SEH-guarded unwind cleanup, and
/// driver-created `ObjectType` procedure dispatch through `seh::call`.
fn driver_fn_and_edge_test() -> Result<(), &'static str> {
    use crate::kcore::seh::{DriverCall, DriverFn, Guard};
    use core::ffi::c_void;
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::status::STATUS_SUCCESS;

    type TenArgFn =
        unsafe extern "C" fn(usize, i8, u32, *mut c_void, u8, i32, usize, u16, i8, usize) -> usize;

    /// # Safety
    /// Test callback; does not dereference any pointer.
    unsafe extern "C" fn ten_args(
        a0: usize,
        a1: i8,
        a2: u32,
        a3: *mut c_void,
        a4: u8,
        a5: i32,
        a6: usize,
        a7: u16,
        a8: i8,
        a9: usize,
    ) -> usize {
        a0.wrapping_add((a1 as isize) as usize)
            .wrapping_add(a2 as usize)
            .wrapping_add(a3.addr())
            .wrapping_add(usize::from(a4))
            .wrapping_add((a5 as isize) as usize)
            .wrapping_add(a6)
            .wrapping_add(usize::from(a7))
            .wrapping_add((a8 as isize) as usize)
            .wrapping_add(a9)
    }

    let cb: DriverFn<TenArgFn> = DriverFn::some(ten_args);
    let mut marker = 0u64;
    let p = (&raw mut marker).cast::<c_void>();
    // SAFETY: `ten_args` is a pure test function taking 10 register-sized args.
    let got = unsafe {
        cb.call(
            (1, -2i8, 30, p, 4, -5i32, 600, 7000, -8i8, 90_000),
            &Guard::Nothing,
        )
    };
    let expected = 1usize
        .wrapping_add((-2isize) as usize)
        .wrapping_add(30)
        .wrapping_add(p.addr())
        .wrapping_add(4)
        .wrapping_add((-5isize) as usize)
        .wrapping_add(600)
        .wrapping_add(7000)
        .wrapping_add((-8isize) as usize)
        .wrapping_add(90_000);
    if got != Some(expected) {
        return Err("DriverFn::call 10-arg dispatch_many returned wrong value");
    }

    // `MmMapMdl` callback raising an exception must unwind cleanly and unmap
    // its temporary VA mapping via `drop_on_unwind`.
    /// # Safety
    /// Test callback invoked inside an SEH `__try` frame.
    unsafe extern "C" fn raising_mdl_cb(_ctx: *mut c_void, _va: *mut c_void) {
        clobber_and_raise(CODE as usize);
    }
    extern "C" fn run_mm_map_mdl(_: usize) {
        let mut buf = [0u8; 64];
        // Use a stack MDL built over nonpaged memory so unwind leaves zero
        // pool allocations behind.
        let mut mdl = nk_ntabi::io::MDL {
            Next: core::ptr::null_mut(),
            Size: core::mem::size_of::<nk_ntabi::io::MDL>() as i16,
            MdlFlags: nk_ntabi::io::MDL_SOURCE_IS_NONPAGED_POOL,
            AllocationProcessorNumber: 0,
            Reserved: 0,
            Process: core::ptr::null_mut(),
            MappedSystemVa: buf.as_mut_ptr().cast(),
            StartVa: buf.as_mut_ptr().cast(),
            ByteCount: 0,
            ByteOffset: 0,
        };
        let mdl_ptr = &raw mut mdl;
        let null_ctx = core::ptr::null_mut();
        // SAFETY: `mdl` is a live stack MDL; `raising_mdl_cb` raises `CODE`.
        let _ =
            unsafe { crate::io::exports::MmMapMdl(mdl_ptr, 0x04, Some(raising_mdl_cb), null_ctx) };
    }
    raises(run_mm_map_mdl, 0, CODE)
        .map_err(|_| "MmMapMdl callback exception did not unwind through SEH")?;

    // Driver-created `ObjectType` procedures must route through `seh::call`
    // (tested via a 10-arg `ParseProcedure` on a driver-indexed test type so
    // zero permanent pool blocks are leaked).
    /// # Safety
    /// Test callback invoked inside an SEH `__try` frame.
    unsafe extern "C" fn raising_parse(
        _parse_object: *mut c_void,
        _object_type: *mut c_void,
        _access_state: *mut c_void,
        _access_mode: i8,
        _attributes: u32,
        _complete_name: *mut UNICODE_STRING,
        _remaining_name: *mut UNICODE_STRING,
        _context: *mut c_void,
        _security_qos: *mut c_void,
        _object: *mut *mut c_void,
    ) -> nk_ntabi::status::NTSTATUS {
        clobber_and_raise(CODE as usize);
        STATUS_SUCCESS
    }
    crate::object::object::with_test_parse_type(raising_parse, |drv_ty| {
        if !drv_ty.is_driver_type() {
            return Err("with_test_parse_type did not assign a driver type index");
        }
        let body = crate::object::object::create(drv_ty, 16)
            .ok_or("object::create failed for driver-created type")?;
        // SAFETY: balances `object::create` above via `ObRef` RAII.
        let _body_ref = unsafe { crate::object::object::ObRef::adopt(body) };
        let proc = drv_ty.parse_procedure();
        let guard = drv_ty.procedure_guard(proc, &Guard::Nothing);
        if matches!(guard, Guard::Builtin) {
            return Err("driver-created ObjectType selected Guard::Builtin");
        }
        extern "C" fn run_ob_parse(ty_addr: usize) {
            // SAFETY: `ty_addr` is the live static `TEST_TYPE` from `with_test_parse_type`.
            let ty = unsafe { &*(ty_addr as *const crate::object::object::ObjectType) };
            let proc = ty.parse_procedure();
            let mut out = core::ptr::null_mut();
            let args = (
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut out,
            );
            let g = ty.procedure_guard(proc, &Guard::Nothing);
            // SAFETY: `raising_parse` raises `CODE` immediately without touching pointers.
            let _ = unsafe { proc.call(args, g) };
        }
        raises(run_ob_parse, core::ptr::from_ref(drv_ty).addr(), CODE)
            .map_err(|_| "driver-created ObjectType ParseProcedure did not unwind through SEH")
    })?;

    // `IoCreateDriver` must use `Guard::Nothing` + unwind cleanup (not
    // `Guard::Base`) so a driver wrapping `IoCreateDriver` in `__try` catches
    // an exception raised by its init routine with zero `DRIVERS`/object leak.
    /// # Safety
    /// Test `DRIVER_INITIALIZE` callback raising `CODE` inside `__try`.
    unsafe extern "C" fn raising_driver_init(
        _driver: *mut nk_ntabi::io::DRIVER_OBJECT,
        _registry_path: *mut UNICODE_STRING,
    ) -> nk_ntabi::status::NTSTATUS {
        clobber_and_raise(CODE as usize);
        STATUS_SUCCESS
    }
    extern "C" fn run_io_create_driver(_: usize) {
        // SAFETY: null name + valid test init function.
        let _ = unsafe {
            crate::io::exports::IoCreateDriver(core::ptr::null(), Some(raising_driver_init))
        };
    }
    raises(run_io_create_driver, 0, CODE)
        .map_err(|_| "IoCreateDriver init exception did not unwind cleanly to caller __try")?;

    // `PoDeleteThermalRequest` must free `Box<ThermalRequest>` and release its
    // `DEVICE_OBJECT` reference even when `InterfaceDereference` raises SEH.
    static THERMAL_REQ: core::sync::atomic::AtomicPtr<c_void> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
    /// # Safety
    /// Test `InterfaceDereference` callback raising `CODE` inside `__try`.
    unsafe extern "C" fn raising_thermal_deref(_ctx: *mut c_void) {
        clobber_and_raise(CODE as usize);
    }
    /// # Safety
    /// Test `IRP_MJ_PNP` handler returning a `THERMAL_COOLING_INTERFACE`.
    unsafe extern "C" fn thermal_pnp_dispatch(
        _dev: *mut nk_ntabi::io::DEVICE_OBJECT,
        irp: *mut nk_ntabi::io::IRP,
    ) -> nk_ntabi::status::NTSTATUS {
        let cb = (raising_thermal_deref as *const ()).cast_mut().cast();
        // SAFETY: `irp` is a live kernel IRP created by `PoCreateThermalRequest`.
        let sp = unsafe { &*(*irp).CurrentStackLocation };
        let iface = sp.Parameters[2] as *mut nk_ntabi::po::THERMAL_COOLING_INTERFACE;
        let status =
            if sp.MinorFunction == nk_ntabi::pnp::IRP_MN_QUERY_INTERFACE && !iface.is_null() {
                // SAFETY: `PoCreateThermalRequest` passes a writable `THERMAL_COOLING_INTERFACE`.
                unsafe { (*iface).InterfaceDereference = cb };
                STATUS_SUCCESS
            } else {
                nk_ntabi::status::STATUS_NOT_SUPPORTED
            };
        // SAFETY: completing our test IRP synchronously.
        unsafe {
            (*irp).IoStatus.Status = status;
            crate::io::exports::IofCompleteRequest(irp, 0);
        }
        status
    }
    extern "C" fn run_delete_thermal(_: usize) {
        let treq = THERMAL_REQ.swap(core::ptr::null_mut(), Ordering::AcqRel);
        // SAFETY: `treq` came from `PoCreateThermalRequest` above.
        unsafe { crate::power::exports::PoDeleteThermalRequest(treq) };
    }
    let tdrv = super::stack::make_driver(thermal_pnp_dispatch)?;
    // SAFETY: balances `make_driver` via `ObRef` RAII.
    let _tdrv_ref = unsafe { crate::object::object::ObRef::adopt(tdrv.cast()) };
    let tdev = super::stack::make_device(tdrv, super::stack::PDO, None)?;
    let mut treq = core::ptr::null_mut();
    let (null_dev, null_ctx, req_out) =
        (core::ptr::null_mut(), core::ptr::null_mut(), &raw mut treq);
    // SAFETY: `tdev` is live; `treq` is writable.
    let tr_st = unsafe {
        crate::power::exports::PoCreateThermalRequest(req_out, tdev, null_dev, null_ctx, 0)
    };
    let unwind_res = if nk_ntabi::status::nt_success(tr_st) && !treq.is_null() {
        THERMAL_REQ.store(treq, Ordering::Release);
        raises(run_delete_thermal, 0, CODE)
    } else {
        Err("PoCreateThermalRequest failed")
    };
    // SAFETY: tear down the temporary test device (`_tdrv_ref` releases `tdrv`).
    unsafe { crate::io::exports::IoDeleteDevice(tdev) };
    unwind_res.map_err(|_| "PoDeleteThermalRequest did not unwind cleanly to caller __try")?;

    // Dropping one of multiple covered thread RAII guards inside `drop_on_unwind`
    // (as `se::rm::delete_logon_session` does between callbacks) must clamp
    // `Thread::unwind_covered` rather than leaving `live < covered`.
    static RM_HITS: AtomicU32 = AtomicU32::new(0);
    extern "C" fn rm_noop(
        _ctx: *mut c_void,
        _luid: *mut nk_ntabi::se::LUID,
    ) -> nk_ntabi::status::NTSTATUS {
        RM_HITS.fetch_add(1, Ordering::Relaxed);
        STATUS_SUCCESS
    }
    RM_HITS.store(0, Ordering::Relaxed);
    let cb_ptr = (rm_noop as *const ()).cast_mut().cast();
    let (mut tag1, mut tag2) = (1u8, 2u8);
    let ctx1 = (&raw mut tag1).cast();
    let ctx2 = (&raw mut tag2).cast();
    let luid = nk_ntabi::se::LUID {
        LowPart: 0x4E4B_524D,
        HighPart: 0,
    };
    let _ = crate::security::rm::create_logon_session(luid);
    // SAFETY: `rm_noop` is a valid callback; unregistered immediately below.
    let reg_ok = unsafe {
        crate::security::exports::SeRegisterLogonSessionTerminatedRoutineEx(cb_ptr, ctx1)
            == STATUS_SUCCESS
            && crate::security::exports::SeRegisterLogonSessionTerminatedRoutineEx(cb_ptr, ctx2)
                == STATUS_SUCCESS
            && crate::security::exports::SeMarkLogonSessionForTerminationNotification(
                &raw const luid,
            ) == STATUS_SUCCESS
    };
    let del_st = crate::security::rm::delete_logon_session(luid);
    let _ = crate::security::exports::SeUnregisterLogonSessionTerminatedRoutineEx(cb_ptr, ctx1);
    let _ = crate::security::exports::SeUnregisterLogonSessionTerminatedRoutineEx(cb_ptr, ctx2);
    if !reg_ok || del_st != STATUS_SUCCESS || RM_HITS.load(Ordering::Relaxed) != 2 {
        return Err("delete_logon_session with 2 callbacks did not invoke both cleanly");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("seh.raise", raise_test);
    r.check("seh.decline", decline_test);
    r.check("seh.edge", edge_test);
    r.check("seh.finally", finally_test);
    r.check("seh.local-unwind", local_unwind_test);
    r.check("seh.cross.region", || cross_test(REGION));
    r.check("seh.cross.irql", || cross_test(IRQL));
    r.check("seh.cross.reference", || cross_test(REFERENCE));
    r.check("seh.cross.nested", || cross_test(OUTER));
    r.check("seh.fault.read", || {
        fault_test(clobber_and_read, UNMAPPED, seh::ACCESS_READ)
    });
    r.check("seh.fault.write", || {
        fault_test(nk_seh_write, UNMAPPED, seh::ACCESS_WRITE)
    });
    r.check("seh.fault.execute", || {
        fault_test(nk_seh_call, UNMAPPED, seh::ACCESS_EXECUTE)
    });
    // A call through a null function pointer: the faulting program
    // counter is zero, which is also how the end of a stack looks.
    r.check("seh.fault.execute-null", || {
        fault_test(nk_seh_call, 0, seh::ACCESS_EXECUTE)
    });
    match other_faults_test() {
        Ok(kinds) => r.ok_with("seh.fault.others", format_args!("{kinds} kinds")),
        Err(why) => r.fail("seh.fault.others", format_args!("{why}")),
    }
    r.check("seh.fault.continue", continue_test);
    match probe_test() {
        Ok(cases) => r.ok_with("seh.probe", format_args!("{cases} probes")),
        Err(why) => r.fail("seh.probe", format_args!("{why}")),
    }
}

// ---- exceptions nothing handles: each ends the boot ---------------------

/// An exception raised in a system thread with no handler beneath
/// stops the system as Windows does.
pub(crate) static THREAD: Group = Group {
    names: &["neg.seh-thread"],
    run: unhandled_in_thread,
    manual: true,
};

fn unhandled_in_thread(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.seh-thread");
    raise(CODE as usize + 1);
    r.fail(
        "neg.seh-thread",
        format_args!("an unhandled raise returned"),
    );
}

/// So does one raised while a system service is served for user mode,
/// with that bugcheck.
pub(crate) static SERVICE: Group = Group {
    names: &["neg.seh-service"],
    run: unhandled_in_service,
    manual: true,
};

fn unhandled_in_service(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.seh-service");
    system_service(|| raise(CODE as usize + 2));
    r.fail(
        "neg.seh-service",
        format_args!("an unhandled raise returned"),
    );
}

/// And one raised in a DPC routine, with that one: the `__try` of the
/// code the DPC interrupted is not asked.
pub(crate) static DPC: Group = Group {
    names: &["neg.seh-dpc"],
    run: unhandled_in_dpc,
    manual: true,
};

/// A body: queue a DPC that raises.
extern "C" fn queue_raising_dpc(_: usize) {
    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn routine(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
        raise(CODE as usize + 3);
    }
    static RAISING: Slot<KDPC> = Slot::new();
    // SAFETY: static storage for a `KDPC`, not queued.
    unsafe {
        KeInitializeDpc(RAISING.ptr(), Some(routine), core::ptr::null_mut());
        KeInsertQueueDpc(RAISING.ptr(), core::ptr::null_mut(), core::ptr::null_mut());
    }
}

fn unhandled_in_dpc(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.seh-dpc");
    arm([ACCEPT, ACCEPT]);
    // SAFETY: the body takes any argument.
    let code = unsafe { nk_seh_try(queue_raising_dpc, 0, 3) };
    r.fail(
        "neg.seh-dpc",
        format_args!("a raise in a DPC routine was survived: the __try around the queueing returned {code:#x}"),
    );
}

/// A frame with no unwind entry between the raise and a handler cannot
/// be crossed: the system stops and names it, however willing the
/// handler beneath.
pub(crate) static NO_ENTRY: Group = Group {
    names: &["neg.seh-no-entry"],
    run: no_unwind_entry,
    manual: true,
};

/// A body: raise from under a function with no unwind entry.
extern "C" fn raise_past_no_unwind(code: usize) {
    // SAFETY: `raise` takes any argument.
    unsafe { nk_seh_no_unwind(raise, code) };
}

fn no_unwind_entry(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.seh-no-entry");
    arm([ACCEPT, ACCEPT]);
    // SAFETY: the body takes any argument.
    let code = unsafe { nk_seh_try(raise_past_no_unwind, CODE as usize + 4, 4) };
    r.fail(
        "neg.seh-no-entry",
        format_args!("the walk passed a function with no unwind entry: the handler got {code:#x}"),
    );
}

/// A fault on a kernel address is no exception: the `__try` around the
/// access is not asked, and the system stops with Windows' bugcheck.
pub(crate) static KERNEL_FAULT: Group = Group {
    names: &["neg.seh-kernel-fault"],
    run: kernel_fault,
    manual: true,
};

fn kernel_fault(r: &mut Report, _: &BootInfo) {
    // Address space that is reserved but has nothing mapped in it.
    let Some(mapping) = crate::memory::map::KernelMapping::reserve(1) else {
        return r.fail(
            "neg.seh-kernel-fault",
            format_args!("no kernel address space"),
        );
    };
    let va = mapping.va();
    kprintln!("NK-NEG-ARMED neg.seh-kernel-fault");
    arm([ACCEPT, ACCEPT]);
    // SAFETY: the read is meant to fault.
    let code = unsafe { nk_seh_try(nk_seh_read, va as usize, 6) };
    r.fail(
        "neg.seh-kernel-fault",
        format_args!("a read of unmapped kernel memory was survived: the __try returned {code:#x}"),
    );
}

/// Nor is a fault at `DISPATCH_LEVEL`, wherever the address.
pub(crate) static FAULT_AT_DISPATCH: Group = Group {
    names: &["neg.seh-fault-at-dispatch"],
    run: fault_at_dispatch,
    manual: true,
};

fn fault_at_dispatch(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.seh-fault-at-dispatch");
    arm([ACCEPT, ACCEPT]);
    let _dispatch = irql::raise_to(irql::DISPATCH_LEVEL);
    // SAFETY: the read is meant to fault.
    let code = unsafe { nk_seh_try(nk_seh_read, UNMAPPED, 7) };
    drop(_dispatch);
    r.fail(
        "neg.seh-fault-at-dispatch",
        format_args!("a fault at DISPATCH_LEVEL was survived: the __try returned {code:#x}"),
    );
}

/// This file's test groups, in the order they run.
pub(crate) static GROUPS: &[&Group] = &[
    &GROUP,
    &THREAD,
    &SERVICE,
    &DPC,
    &NO_ENTRY,
    &KERNEL_FAULT,
    &FAULT_AT_DISPATCH,
];
