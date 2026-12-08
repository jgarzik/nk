//! What drivers ask of the kernel debugger. NK has none: Windows'
//! state for that is a debugger never set up (`KdPitchDebugger`), and
//! each routine here answers as the pinned kernel's does in it. The
//! debugger's lock and its list of power handlers are real all the
//! same, as they are on Windows.

#![allow(non_snake_case)]

use crate::kcore::kspin;
use crate::kcore::{Rank, SpinLock};
use core::ffi::c_void;
use nk_kcore::kdpower::{Handler, Handlers};
use nk_ntabi::ke::KSPIN_LOCK;
use nk_ntabi::status::{
    NTSTATUS, STATUS_DEBUGGER_INACTIVE, STATUS_INSUFFICIENT_RESOURCES, STATUS_NOT_FOUND,
    STATUS_SUCCESS,
};

/// The debugger's lock: a spin lock of the kind drivers have, which a
/// driver holds from `KdAcquireDebuggerLock` to `KdReleaseDebuggerLock`.
static DEBUGGER_LOCK: KSPIN_LOCK = KSPIN_LOCK::new(0);

/// The routines registered to be called around a power transition.
static POWER_HANDLERS: SpinLock<Handlers> = SpinLock::new(Rank::TableLeaf, Handlers::new());

/// `KdAcquireDebuggerLock` (undocumented): take the debugger's lock,
/// raising to `DISPATCH_LEVEL`; the IRQL before goes to `old_irql`.
///
/// # Safety
/// `old_irql` points to room for an IRQL; the caller is at or below
/// `DISPATCH_LEVEL` and does not hold the lock.
pub(crate) unsafe extern "C" fn KdAcquireDebuggerLock(old_irql: *mut u8) {
    // SAFETY: `DEBUGGER_LOCK` is an initialized static spin lock.
    let old = unsafe {
        kspin::KeAcquireSpinLockRaiseToDpc(core::ptr::from_ref(&DEBUGGER_LOCK).cast_mut())
    };
    // SAFETY: `old_irql` points to room for an IRQL per the contract.
    unsafe { old_irql.write(old) };
}

/// `KdReleaseDebuggerLock` (undocumented): give the debugger's lock
/// back and return to `old_irql`.
///
/// # Safety
/// The caller holds the lock, taken with `KdAcquireDebuggerLock`, which
/// gave it `old_irql`.
pub(crate) unsafe extern "C" fn KdReleaseDebuggerLock(old_irql: u8) {
    // SAFETY: per the contract.
    unsafe { kspin::KeReleaseSpinLock(core::ptr::from_ref(&DEBUGGER_LOCK).cast_mut(), old_irql) };
}

/// [`KdDisableDebugger`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kddisabledebugger):
/// turn the debugger off. There is none to turn off:
/// `STATUS_DEBUGGER_INACTIVE`.
pub(crate) extern "C" fn KdDisableDebugger() -> NTSTATUS {
    STATUS_DEBUGGER_INACTIVE
}

/// [`KdEnableDebugger`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kdenabledebugger):
/// turn the debugger back on. There is none: `STATUS_DEBUGGER_INACTIVE`.
pub(crate) extern "C" fn KdEnableDebugger() -> NTSTATUS {
    STATUS_DEBUGGER_INACTIVE
}

/// `KdRegisterPowerHandler` (undocumented): register a routine for the
/// debugger to call around a power transition, for a handle. With no
/// debugger no transition calls it (`KdPowerTransitionEx`).
///
/// Callable at or below `DISPATCH_LEVEL`.
///
/// # Safety
/// `handle` points to room for a pointer.
pub(crate) unsafe extern "C" fn KdRegisterPowerHandler(
    routine: *mut c_void,
    context: *mut c_void,
    handle: *mut *mut c_void,
) -> NTSTATUS {
    let registered = POWER_HANDLERS.lock().register(Handler {
        routine: routine.addr(),
        context: context.addr(),
    });
    match registered {
        Some(number) => {
            // SAFETY: per the contract. The handle is the
            // registration's number: it is opaque to the driver.
            unsafe { handle.write_unaligned(core::ptr::without_provenance_mut(number)) };
            STATUS_SUCCESS
        }
        None => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// `KdDeregisterPowerHandler` (undocumented): take back a registration.
/// `STATUS_NOT_FOUND` for a handle that names none.
pub(crate) extern "C" fn KdDeregisterPowerHandler(handle: *mut c_void) -> NTSTATUS {
    match POWER_HANDLERS.lock().deregister(handle.addr()) {
        Some(_) => STATUS_SUCCESS,
        None => STATUS_NOT_FOUND,
    }
}

/// `KdPowerTransitionEx` (undocumented): tell the debugger the machine
/// is entering or leaving a power state, so that it moves its
/// transport and calls the registered routines. With a debugger never
/// set up Windows' routine succeeds at once, calling none.
pub(crate) extern "C" fn KdPowerTransitionEx(_state: u32, _reinitialize: u8) -> NTSTATUS {
    STATUS_SUCCESS
}

/// [`DbgBreakPoint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-dbgbreakpoint):
/// execute a breakpoint trap instruction. With no debugger attached this
/// raises `STATUS_BREAKPOINT` through SEH (stopping the system if unhandled),
/// or resumes past the instruction when `debug=on` is set.
pub(crate) extern "C" fn DbgBreakPoint() {
    crate::arch::driver_breakpoint();
}

/// [`DbgBreakPointWithStatus`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-dbgbreakpointwithstatus):
/// execute a breakpoint trap carrying a status code.
pub(crate) extern "C" fn DbgBreakPointWithStatus(_status: u32) {
    crate::arch::driver_breakpoint();
}

/// [`KdRefreshDebuggerNotPresent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kdrefreshdebuggernotpresent):
/// refresh and return `KdDebuggerNotPresent`. NK speaks no Windows kernel
/// debugger protocol, so this always returns true (`1`).
pub(crate) extern "C" fn KdRefreshDebuggerNotPresent() -> u8 {
    super::variables::KdDebuggerNotPresent
        .0
        .load(core::sync::atomic::Ordering::Relaxed)
}

/// [`KdChangeOption`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kdchangeoption):
/// query or update kernel debugger state (`i8042prt.sys`). NK has no active
/// kernel debugger transport, so this honestly reports
/// `STATUS_DEBUGGER_INACTIVE`.
pub(crate) extern "C" fn KdChangeOption(
    _option: u32,
    _in_buffer_bytes: u32,
    _in_buffer: *mut c_void,
    _out_buffer_bytes: u32,
    _out_buffer: *mut c_void,
    _out_buffer_needed: *mut u32,
) -> NTSTATUS {
    0xC000_0354u32 as NTSTATUS // STATUS_DEBUGGER_INACTIVE
}

/// [`KdPollBreakIn`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kdpollbreakin):
/// check whether the kernel debugger has requested a break-in (`vmbus.sys`).
/// Always returns `0` (`FALSE`) while no kernel debugger transport is active.
pub(crate) extern "C" fn KdPollBreakIn() -> u8 {
    0
}
