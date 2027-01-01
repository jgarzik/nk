//! Kernel core: synchronisation and processor state.

pub(crate) mod apc;
pub(crate) mod bugcheck;
pub(crate) mod dpc;
pub(crate) mod entropy;
pub(crate) mod expand;
pub(crate) mod exports;
pub(crate) mod interrupt;
pub(crate) mod ipi;
pub(crate) mod irql;
pub(crate) mod kinterrupt;
pub(crate) mod kspin;
pub(crate) mod kuser;
pub(crate) mod mutex;
pub(crate) mod object;
pub(crate) mod pcr;
pub(crate) mod percpu;
pub(crate) mod queue;
pub(crate) mod seh;
pub(crate) mod smp;
pub(crate) mod spinlock;
pub(crate) mod suspend;
pub(crate) mod syscalls;
pub(crate) mod thread;
pub(crate) mod time;
pub(crate) mod timer;
pub(crate) mod timer2;
pub(crate) mod unwind;
pub(crate) mod wait;

pub(crate) use spinlock::{Rank, Ranked, SpinLock};
pub(crate) use wait::{Event, EventKind, EventSlot, StaticEvent};

/// Recommended shared-data cache-line alignment in bytes (`KeGetRecommendedSharedDataAlignment`).
pub(crate) const CACHE_LINE: u32 = 64;

/// Typed `KPROCESSOR_MODE` replacing raw `i8` mode flags across the kernel
/// core and syscall boundary.
#[repr(i8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PreviousMode {
    Kernel = 0,
    User = 1,
}

impl PreviousMode {
    /// Convert a raw NT `KPROCESSOR_MODE` (`0` = Kernel, non-zero = User).
    #[inline]
    pub(crate) const fn from_raw(raw: i8) -> Self {
        if raw == nk_ntabi::io::KERNEL_MODE {
            Self::Kernel
        } else {
            Self::User
        }
    }

    /// Current thread's authoritative `KTHREAD.PreviousMode`.
    #[inline]
    pub(crate) fn current() -> Self {
        thread::previous_mode()
    }

    /// Raw NT `KPROCESSOR_MODE` representation (`0` or `1`).
    #[inline]
    pub(crate) const fn as_i8(self) -> i8 {
        self as i8
    }

    /// Whether this mode represents a user-mode caller.
    #[inline]
    pub(crate) const fn is_user(self) -> bool {
        matches!(self, Self::User)
    }

    /// Whether this mode represents a kernel-mode caller.
    #[inline]
    pub(crate) const fn is_kernel(self) -> bool {
        matches!(self, Self::Kernel)
    }
}

#[cfg(feature = "selftest")]
use crate::arch;
use nk_ntabi::status::{NtResult, NtSuccess};

#[cfg(feature = "selftest")]
/// Take a breakpoint exception and come back: proves the vector table,
/// the entry stub's register save/restore and the handler all work.
pub(crate) fn trap_self_test() -> Result<(), &'static str> {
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

/// `NtFlushProcessWriteBuffers`: execute a full memory barrier on every online
/// processor (imported by `d3d11.dll`).
pub(crate) fn flush_process_write_buffers(
    _rq: &crate::syscall::capture::Requestor<'_>,
) -> NtResult {
    if smp::online_count() > 1 {
        ipi::call_all(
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
    Ok(NtSuccess::SUCCESS)
}
