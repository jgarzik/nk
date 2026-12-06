//! Kernel core: synchronisation and processor state.

pub mod apc;
pub mod bugcheck;
pub mod dpc;
pub mod entropy;
pub mod expand;
pub mod interrupt;
pub mod ipi;
pub mod irql;
pub mod kinterrupt;
pub mod kspin;
pub mod mutex;
pub mod object;
pub mod pcr;
pub mod percpu;
pub mod queue;
pub mod seh;
pub mod smp;
pub mod spinlock;
pub mod thread;
pub mod time;
pub mod timer;
pub mod timer2;
pub mod unwind;
pub mod wait;

pub use spinlock::{Rank, Ranked, SpinLock};
pub use wait::{Event, EventKind, EventSlot, StaticEvent};

#[cfg(feature = "selftest")]
use crate::arch;

#[cfg(feature = "selftest")]
/// Take a breakpoint exception and come back: proves the vector table,
/// the entry stub's register save/restore and the handler all work.
pub fn trap_self_test() -> Result<(), &'static str> {
    let before = arch::breakpoints();
    // A value the stub must preserve across the exception.
    let canary = core::hint::black_box(0x5A5A_1234_ABCD_EF01u64);
    arch::breakpoint();
    if arch::breakpoints() != before + 1 {
        return Err("breakpoint was not counted");
    }
    if core::hint::black_box(canary) != 0x5A5A_1234_ABCD_EF01 {
        return Err("a register was corrupted across the exception");
    }
    Ok(())
}

/// `KeInvalidateRangeAllCaches`: flush and invalidate CPU caches covering
/// `[base, base + length)` (imported by `cdd.dll`).
///
/// # Safety
/// `base` is null or readable for `length` bytes.
#[allow(non_snake_case)]
pub unsafe extern "C" fn KeInvalidateRangeAllCaches(base: *const core::ffi::c_void, length: u32) {
    if base.is_null() || length == 0 {
        return;
    }
    crate::arch::invalidate_cache_range(base.addr(), length as usize);
}

/// `NtFlushProcessWriteBuffers`: execute a full memory barrier on every online
/// processor (imported by `d3d11.dll`).
pub(crate) fn flush_process_write_buffers(
    _rq: &crate::svc::capture::Requestor<'_>,
) -> Result<nk_ntabi::status::NTSTATUS, nk_ntabi::status::NTSTATUS> {
    if smp::online_count() > 1 {
        ipi::call(
            u64::MAX,
            |_| {
                // SeqCst: full-barrier ABI required by `NtFlushProcessWriteBuffers`.
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            },
            0,
        );
    } else {
        // SeqCst: full-barrier ABI required by `NtFlushProcessWriteBuffers`.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
    Ok(nk_ntabi::status::STATUS_SUCCESS)
}

/// `KeInvalidateAllCaches`: invalidate CPU caches across every online processor
/// (imported by `dxgmms1.sys` and `dxgmms2.sys`). Returns `TRUE` (`1`).
#[allow(non_snake_case)]
pub extern "C" fn KeInvalidateAllCaches() -> u8 {
    crate::arch::invalidate_all_caches();
    1
}

/// `KeSweepLocalCaches`: flush/invalidate the current processor's caches
/// (`ehstortcgdrv.sys`, `fvevol.sys`).
#[allow(non_snake_case)]
pub extern "C" fn KeSweepLocalCaches() {
    crate::arch::invalidate_all_caches();
}
