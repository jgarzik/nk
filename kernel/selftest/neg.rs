//! Tests that are supposed to go wrong.
//!
//! A test suite that cannot fail proves nothing, so these check the
//! machinery itself: that a kernel bug stops the machine with a bugcheck
//! the harness sees, and that a failing test is reported as one. Each is
//! `manual`: it runs only in a boot that asks for it by name, and that
//! boot's scenario (`tools/scenarios.toml`) states the expected outcome.
//!
//! Before provoking a bugcheck a test prints `NK-NEG-ARMED <name>`. The
//! judge accepts a bugcheck only after that line, so a crash on the way
//! to the test is not mistaken for the one the test meant to cause.

use crate::kcore::{Rank, SpinLock, irql};
use crate::lib::bootinfo::BootInfo;
use crate::memory;
use crate::test::{Group, Report, Slot};
use core::ffi::c_void;
use nk_ntabi::ke::KDPC;

/// A Rust panic in the kernel must become a bugcheck.
pub(super) static PANIC: Group = Group {
    names: &["neg.panic"],
    run: panic,
    manual: true,
};

fn panic(_: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.panic");
    panic!("neg.panic: deliberate panic");
}

/// A stop before the boot processor has a thread must be reported like
/// any other, with the words of its stack. No group can run that early:
/// `main` calls this before it makes the first thread, and the test is
/// asked for by its whole name.
pub(crate) fn early_panic(info: &BootInfo) {
    if info.option("test") == Some("neg.early-panic") {
        kprintln!("NK-NEG-ARMED neg.early-panic");
        panic!("neg.early-panic: deliberate panic before the first thread");
    }
}

/// A stray memory access in kernel mode must become a bugcheck.
pub(super) static FAULT: Group = Group {
    names: &["neg.fault"],
    run: fault,
    manual: true,
};

fn fault(r: &mut Report, _: &BootInfo) {
    // Address space that is reserved but has nothing mapped in it.
    let Some(mapping) = memory::map::KernelMapping::reserve(1) else {
        return r.fail("neg.fault", format_args!("no kernel address space"));
    };
    let va = mapping.va();
    kprintln!("NK-NEG-ARMED neg.fault");
    // SAFETY: not safe, by design: the read must fault. The kernel
    // bugchecks in the fault handler and never returns here.
    let byte = unsafe { (va as *const u8).read_volatile() };
    r.fail(
        "neg.fault",
        format_args!("read of unmapped {va:#x} returned {byte:#x}"),
    );
}

/// A null pointer must fault: nothing of firmware's or anyone's is
/// mapped at the bottom of the address space.
pub(super) static NULL: Group = Group {
    names: &["neg.null"],
    run: null,
    manual: true,
};

fn null(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.null");
    // SAFETY: not safe, by design: the read must fault. The address is
    // hidden from the compiler, which knows a null read cannot happen.
    let byte = unsafe { core::hint::black_box(core::ptr::null::<u8>()).read_volatile() };
    r.fail(
        "neg.null",
        format_args!("read of address zero returned {byte:#x}"),
    );
}

/// Ordinary memory must not be readable at its physical address: the
/// low half holds firmware's runtime regions and nothing else, where
/// firmware's own map had all of memory.
pub(super) static LOW_MEMORY: Group = Group {
    names: &["neg.low-memory"],
    run: low_memory,
    manual: true,
};

fn low_memory(r: &mut Report, _: &BootInfo) {
    let Some(frame) = memory::OwnedFrame::alloc() else {
        return r.fail("neg.low-memory", format_args!("no frames"));
    };
    let pa = frame.pa();
    kprintln!("NK-NEG-ARMED neg.low-memory");
    // SAFETY: not safe, by design: the read must fault.
    let byte = unsafe { (pa.raw() as *const u8).read_volatile() };
    drop(frame);
    r.fail(
        "neg.low-memory",
        format_args!("read of memory at its physical address {pa:#x} returned {byte:#x}"),
    );
}

/// A test that fails. The harness must report the boot as failed.
pub(super) static META_FAIL: Group = Group {
    names: &["meta.fail"],
    run: meta_fail,
    manual: true,
};

fn meta_fail(r: &mut Report, _: &BootInfo) {
    r.fail("meta.fail", format_args!("deliberate failure"));
}

/// Running off the end of the kernel stack must be reported as that, not
/// as silent corruption or an unexplained fault.
pub(super) static STACK_OVERFLOW: Group = Group {
    names: &["neg.stack-overflow"],
    run: stack_overflow,
    manual: true,
};

/// Recurse without end. Each call keeps a buffer alive across the next,
/// so the compiler cannot turn the recursion into a loop.
#[inline(never)]
#[allow(unconditional_recursion, reason = "overflowing the stack is the test")]
fn descend(depth: u64) -> u64 {
    let mut pad = [depth as u8; 256];
    core::hint::black_box(&mut pad);
    descend(depth + 1) + u64::from(pad[0])
}

fn stack_overflow(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.stack-overflow");
    let depth = descend(0);
    r.fail(
        "neg.stack-overflow",
        format_args!("unbounded recursion returned {depth}"),
    );
}

/// The same in a DPC routine, which runs on its processor's DPC stack,
/// not on the thread's.
pub(super) static DPC_STACK_OVERFLOW: Group = Group {
    names: &["neg.dpc-stack-overflow"],
    run: dpc_stack_overflow,
    manual: true,
};

fn dpc_stack_overflow(r: &mut Report, _: &BootInfo) {
    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn routine(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
        descend(0);
    }
    static DPC: Slot<KDPC> = Slot::new();
    kprintln!("NK-NEG-ARMED neg.dpc-stack-overflow");
    // SAFETY: static storage for a `KDPC`, not queued.
    unsafe {
        crate::kcore::exports::KeInitializeDpc(DPC.ptr(), Some(routine), core::ptr::null_mut());
        crate::kcore::exports::KeInsertQueueDpc(
            DPC.ptr(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
    }
    r.fail(
        "neg.dpc-stack-overflow",
        format_args!("unbounded recursion in a DPC routine returned"),
    );
}

static LOW: SpinLock<()> = SpinLock::new(Rank::Pool, ());
static HIGH: SpinLock<()> = SpinLock::new(Rank::Pfn, ());

/// Taking locks against their rank order must stop the system: two
/// processors doing it in opposite orders would each wait for the other.
pub(super) static LOCK_ORDER: Group = Group {
    names: &["neg.lock-order"],
    run: lock_order,
    manual: true,
};

fn lock_order(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.lock-order");
    let _high = HIGH.lock();
    let _low = LOW.lock();
    r.fail(
        "neg.lock-order",
        format_args!("locks were taken out of rank order"),
    );
}

/// Taking a lock already held must stop the system rather than wait for
/// itself forever.
pub(super) static LOCK_TWICE: Group = Group {
    names: &["neg.lock-twice"],
    run: lock_twice,
    manual: true,
};

fn lock_twice(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.lock-twice");
    let _first = LOW.lock();
    let _second = LOW.lock();
    r.fail(
        "neg.lock-twice",
        format_args!("a held lock was taken again"),
    );
}

/// "Lowering" the IRQL to a higher level must stop the system.
pub(super) static IRQL_LOWER: Group = Group {
    names: &["neg.irql-lower"],
    run: irql_lower,
    manual: true,
};

fn irql_lower(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.irql-lower");
    irql::testing::lower_for_neg_test(irql::DISPATCH_LEVEL);
    r.fail(
        "neg.irql-lower",
        format_args!("the IRQL was lowered upward"),
    );
}

/// Dropping nested `Raised` IRQL guards out of LIFO order must stop the system.
pub(super) static IRQL_LIFO: Group = Group {
    names: &["neg.irql-lifo"],
    run: irql_lifo,
    manual: true,
};

fn irql_lifo(r: &mut Report, _: &BootInfo) {
    let outer = irql::raise_to(irql::DISPATCH_LEVEL);
    let inner = irql::raise_to(irql::DISPATCH_LEVEL);
    kprintln!("NK-NEG-ARMED neg.irql-lifo");
    drop(outer);
    drop(inner);
    r.fail(
        "neg.irql-lifo",
        format_args!("out-of-order Raised IRQL guards were dropped without bugcheck"),
    );
}

/// Calling a driver routine with `Guard::Nothing` while an uncovered thread
/// RAII guard is live must stop the system.
pub(super) static SEH_LIVE_GUARD: Group = Group {
    names: &["neg.seh-live-guard"],
    run: seh_live_guard,
    manual: true,
};

fn seh_live_guard(r: &mut Report, _: &BootInfo) {
    let _raised = irql::raise_to(nk_ntabi::pcr::APC_LEVEL);
    kprintln!("NK-NEG-ARMED neg.seh-live-guard");
    super::except::call_noop_nothing();
    r.fail(
        "neg.seh-live-guard",
        format_args!("seh::call(Guard::Nothing) returned with an uncovered thread RAII guard"),
    );
}

/// A breakpoint executed as a driver's `DbgBreakPoint` would execute it:
/// with no debugger, the system must stop, as Windows does.
pub(super) static BREAKPOINT: Group = Group {
    names: &["neg.breakpoint"],
    run: breakpoint,
    manual: true,
};

fn breakpoint(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.breakpoint");
    crate::arch::driver_breakpoint();
    // With `debug=on` a debugger is taken to be attached and to say go:
    // then getting here is right, and the scenario expects it.
    r.ok("neg.breakpoint");
}

/// Kernel code closing a kernel handle that is protected from close
/// must stop the system, as on Windows; user mode is only refused.
pub(super) static PROTECTED_CLOSE: Group = Group {
    names: &["neg.protected-close"],
    run: protected_close,
    manual: true,
};

fn protected_close(r: &mut Report, _: &BootInfo) {
    let why = crate::object::handle::protected_close_test(|| {
        kprintln!("NK-NEG-ARMED neg.protected-close");
    });
    r.fail("neg.protected-close", format_args!("{why}"));
}

/// An error raised with `OptionShutdownSystem` must stop the system with
/// the error's status and parameters, before any port is asked: Windows
/// 10 19045 was measured to, whatever the process's error mode is.
pub(super) static HARD_ERROR: Group = Group {
    names: &["neg.hard-error"],
    run: hard_error,
    manual: true,
};

fn hard_error(r: &mut Report, _: &BootInfo) {
    use nk_ntabi::harderror::OPTION_SHUTDOWN_SYSTEM;
    use nk_ntabi::io::UNICODE_STRING;
    let text = [0x4Eu16, 0x4B];
    let string = UNICODE_STRING {
        Length: 4,
        MaximumLength: 4,
        Buffer: text.as_ptr().cast_mut(),
    };
    let parameters = [0x1234, (&raw const string).expose_provenance()];
    let mut response = 0u32;
    kprintln!("NK-NEG-ARMED neg.hard-error");
    // SAFETY: the parameters, the string and the response are this frame's.
    let status = unsafe {
        crate::syscall::nt::NtRaiseHardError(
            0xE000_0001u32.cast_signed(),
            2,
            0b10,
            parameters.as_ptr().cast(),
            OPTION_SHUTDOWN_SYSTEM,
            &raw mut response,
        )
    };
    r.fail(
        "neg.hard-error",
        format_args!("the call returned {status:#010x}"),
    );
}

/// A routine NK exports as a trap must stop the system naming itself
/// when a driver calls it: a driver that reaches one is not let go on
/// with an answer NK never worked out.
pub(super) static TRAP: Group = Group {
    names: &["neg.trap"],
    run: trap,
    manual: true,
};

/// Call `IoAssignResources` through the address its import of the name is
/// bound to, verifying that an unimplemented trap stops the system naming itself.
fn trap(r: &mut Report, _: &BootInfo) {
    let Some(bound) = crate::export::resolve(b"ntoskrnl.exe", b"IoAssignResources") else {
        return r.fail(
            "neg.trap",
            format_args!("IoAssignResources is not exported"),
        );
    };
    type AssignResources = unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    // SAFETY: the address of a function of the driver calling
    // convention, which is what the export table holds for a name.
    let routine = unsafe { core::mem::transmute::<usize, AssignResources>(bound as usize) };
    let mut list = core::ptr::null_mut();
    kprintln!("NK-NEG-ARMED neg.trap");
    // SAFETY: the routine's documented arguments; a trap reads none.
    let status = unsafe {
        routine(
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut list,
        )
    };
    r.fail(
        "neg.trap",
        format_args!("a trap returned {status:#x} and list {list:p}"),
    );
}

/// This file's test groups, in the order they run.
/// A fatal hardware error reported to the HAL must stop the system as
/// Windows stops for one.
pub(super) static HARDWARE_ERROR: Group = Group {
    names: &["neg.hardware-error"],
    run: hardware_error,
    manual: true,
};

fn hardware_error(_: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.hardware-error");
    crate::hal::fatal::stop_test()
}

/// Releasing system address space a mapping does not hold
/// (`MmUnmapIoSpace` of more pages than were mapped) must stop the
/// system as Windows' `MiReleasePtes` does: `SYSTEM_PTE_MISUSE`, 0x302.
pub(super) static UNMAP_IO_SPACE: Group = Group {
    names: &["neg.unmap-io-space"],
    run: unmap_io_space,
    manual: true,
};

fn unmap_io_space(r: &mut Report, _: &BootInfo) {
    // A page of RAM, mapped for one page and unmapped for two: the
    // second page was never the mapping's.
    let va = crate::memory::exports::MmMapIoSpaceEx(0x10_0000, 4096, 0x04);
    if va.is_null() {
        return r.fail(
            "neg.unmap-io-space",
            format_args!("the page could not be mapped"),
        );
    }
    kprintln!("NK-NEG-ARMED neg.unmap-io-space");
    // SAFETY: negative test intentionally exercising bugcheck on oversized unmap.
    unsafe { crate::memory::exports::MmUnmapIoSpace(va, 2 * 4096) };
    r.fail(
        "neg.unmap-io-space",
        format_args!("an unmapping of pages never mapped returned"),
    );
}

/// Direct kernel dereference of a user-accessible (`Prot::USER_RW`) page
/// outside the user-access leaf must trigger a SMAP (x86-64) or PAN (arm64)
/// violation bugcheck.
pub(super) static SMAP_VIOLATION: Group = Group {
    names: &["neg.smap-violation"],
    run: smap_violation,
    manual: true,
};

fn smap_violation(r: &mut Report, _: &BootInfo) {
    const VA: u64 = crate::memory::user::USER_PROBE_ADDRESS - 4 * crate::memory::PAGE_SIZE as u64;
    let Some(frame) = crate::memory::OwnedFrame::alloc() else {
        return r.fail("neg.smap-violation", format_args!("cannot allocate frame"));
    };
    let Ok(mapping) = crate::memory::map::KernelMapping::map_fixed_at(
        VA,
        frame.pa(),
        1,
        crate::lib::memory::pt::Prot::USER_RW,
    ) else {
        return r.fail(
            "neg.smap-violation",
            format_args!("cannot map Prot::USER_RW page"),
        );
    };
    kprintln!("NK-NEG-ARMED neg.smap-violation");
    // SAFETY: negative test intentionally dereferencing a USER_RW page from
    // kernel mode outside `mm::user` to verify SMAP/PAN enforcement.
    let val = unsafe { core::ptr::with_exposed_provenance::<u64>(VA as usize).read_volatile() };
    drop(mapping);
    drop(frame);
    r.fail(
        "neg.smap-violation",
        format_args!("direct kernel read of USER_RW page succeeded (val={val:#x})"),
    );
}

/// Holding an uncovered thread RAII guard and entering `seh::drop_on_unwind`
/// with a non-guard owner (`()`) must bugcheck rather than silently blessing
/// the outer uncovered guard.
pub(super) static SEH_UNDO_BLESSING: Group = Group {
    names: &["neg.seh-undo-blessing"],
    run: seh_undo_blessing,
    manual: true,
};

fn seh_undo_blessing(r: &mut Report, _: &BootInfo) {
    let _raised = irql::raise_to(nk_ntabi::pcr::APC_LEVEL);
    kprintln!("NK-NEG-ARMED neg.seh-undo-blessing");
    crate::kcore::seh::drop_on_unwind((), |()| {
        super::except::call_noop_nothing();
    });
    r.fail(
        "neg.seh-undo-blessing",
        format_args!("seh::drop_on_unwind(()) silently blessed an outer uncovered RAII guard"),
    );
}

/// Raising an SEH exception from NK while holding an uncovered thread RAII
/// guard must bugcheck in `seh::raise` rather than unwinding past the guard.
pub(super) static SEH_RAISE_GUARD: Group = Group {
    names: &["neg.seh-raise-guard"],
    run: seh_raise_guard,
    manual: true,
};

fn seh_raise_guard(r: &mut Report, _: &BootInfo) {
    extern "C" fn raise_under_guard(_: usize) {
        let _raised = irql::raise_to(nk_ntabi::pcr::APC_LEVEL);
        super::except::raise_test_code();
    }
    kprintln!("NK-NEG-ARMED neg.seh-raise-guard");
    super::except::raises(raise_under_guard, 0, super::except::CODE).ok();
    r.fail(
        "neg.seh-raise-guard",
        format_args!("seh::raise unwound past an uncovered thread RAII guard"),
    );
}

/// Writing to kernel `.text` through its direct-map alias must hardware-fault
/// with `PAGE_FAULT_IN_NONPAGED_AREA`.
pub(super) static DIRECT_RO: Group = Group {
    names: &["neg.direct-ro"],
    run: direct_ro,
    manual: true,
};

fn direct_ro(r: &mut Report, _: &BootInfo) {
    let text_va = (direct_ro as fn(&mut Report, &BootInfo)) as *const () as usize as u64;
    let Some(pa) = memory::map::translate(text_va) else {
        return r.fail("neg.direct-ro", format_args!("kernel text not mapped"));
    };
    let alias = memory::phys_to_virt(pa);
    kprintln!("NK-NEG-ARMED neg.direct-ro");
    // SAFETY: deliberately unsound write to RO+NX direct-map alias of kernel
    // `.text`; hardware must trap and bugcheck before returning here.
    unsafe { alias.write_volatile(0x90) };
    r.fail(
        "neg.direct-ro",
        format_args!("write to direct-map alias {alias:p} of kernel text did not fault"),
    );
}

/// Executing code from the direct physical map must hardware-fault (NX / PXN).
pub(super) static DIRECT_NX: Group = Group {
    names: &["neg.direct-nx"],
    run: direct_nx,
    manual: true,
};

fn direct_nx(r: &mut Report, _: &BootInfo) {
    let Some(frame) = memory::OwnedFrame::alloc() else {
        return r.fail("neg.direct-nx", format_args!("no frames"));
    };
    let ptr = memory::phys_to_virt(frame.pa());
    kprintln!("NK-NEG-ARMED neg.direct-nx");
    crate::kcore::seh::drop_on_unwind(frame, |_frame| {
        // SAFETY: deliberately unsound jump to NX direct-map address; hardware
        // must trap on instruction fetch before decoding any instruction.
        unsafe {
            crate::kcore::seh::call(ptr.addr(), [0; 4], &crate::kcore::seh::Guard::Nothing);
        }
    });
    r.fail(
        "neg.direct-nx",
        format_args!("executing direct-map page {ptr:p} did not fault"),
    );
}

/// Freeing a null pointer through a driver-export free path must bugcheck
/// `0xC2 BAD_POOL_CALLER`, matching Windows.
pub(super) static NULL_FREE: Group = Group {
    names: &["neg.null-free"],
    run: null_free,
    manual: true,
};

fn null_free(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.null-free");
    // SAFETY: deliberately invalid null free; must bugcheck `BAD_POOL_CALLER`.
    unsafe { memory::exports::MmFreeContiguousMemory(core::ptr::null_mut()) };
    r.fail(
        "neg.null-free",
        format_args!("MmFreeContiguousMemory(NULL) returned instead of bugchecking"),
    );
}

pub(super) static GROUPS: &[&Group] = &[
    &PANIC,
    &UNMAP_IO_SPACE,
    &SMAP_VIOLATION,
    &HARDWARE_ERROR,
    &FAULT,
    &DIRECT_RO,
    &DIRECT_NX,
    &NULL,
    &NULL_FREE,
    &LOW_MEMORY,
    &STACK_OVERFLOW,
    &DPC_STACK_OVERFLOW,
    &LOCK_ORDER,
    &LOCK_TWICE,
    &IRQL_LOWER,
    &IRQL_LIFO,
    &SEH_LIVE_GUARD,
    &SEH_UNDO_BLESSING,
    &SEH_RAISE_GUARD,
    &META_FAIL,
    &BREAKPOINT,
    &PROTECTED_CLOSE,
    &HARD_ERROR,
    &TRAP,
];
