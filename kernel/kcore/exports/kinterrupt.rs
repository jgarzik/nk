//! WDK driver DDI exports extracted from `kernel/kcore/kinterrupt.rs`.

#![allow(non_snake_case)]

use super::super::kinterrupt::*;
use super::super::seh::{self};
use core::ffi::c_void;
use nk_ntabi::interrupt::{GROUP_AFFINITY, KINTERRUPT, KSYNCHRONIZE_ROUTINE};
use nk_ntabi::ke::KIRQL;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// [`KeAcquireInterruptSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireinterruptspinlock):
/// raise to the interrupt's `SynchronizeIrql` and take its lock, which
/// keeps its service routine out on every processor. Returns the IRQL
/// to go back to.
///
/// # Safety
/// `interrupt` is a connected interrupt object.
#[deprecated(note = "NT export shim; interior code must call `kinterrupt::acquire_spin_lock`")]
pub(crate) unsafe extern "C" fn KeAcquireInterruptSpinLock(interrupt: *mut KINTERRUPT) -> KIRQL {
    // SAFETY: per the contract.
    unsafe { acquire_spin_lock(interrupt) }
}

/// [`KeReleaseInterruptSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinterruptspinlock).
///
/// # Safety
/// The caller holds the interrupt's lock, taken with the routine above.
#[deprecated(note = "NT export shim; interior code must call `kinterrupt::release_spin_lock`")]
pub(crate) unsafe extern "C" fn KeReleaseInterruptSpinLock(
    interrupt: *mut KINTERRUPT,
    old_irql: KIRQL,
) {
    // SAFETY: per the contract.
    unsafe { release_spin_lock(interrupt, old_irql) }
}

/// [`KeSynchronizeExecution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesynchronizeexecution):
/// run the driver's routine as the interrupt's service routine runs, at
/// its `SynchronizeIrql` with its lock held, so the two never run at
/// once. Returns what the routine returns.
///
/// # Safety
/// `interrupt` is a connected interrupt object; the routine may be
/// called with `context`.
pub(crate) unsafe extern "C" fn KeSynchronizeExecution(
    interrupt: *mut KINTERRUPT,
    routine: Option<KSYNCHRONIZE_ROUTINE>,
    context: *mut c_void,
) -> u8 {
    let Some(routine) = routine else {
        return 0;
    };
    // SAFETY: caller guarantees `interrupt` is a connected interrupt object.
    let old_irql = unsafe { acquire_spin_lock(interrupt) };
    let mut held = Held {
        interrupt,
        old_irql,
    };
    let guard = seh::Guard::Undo {
        undo: let_go,
        context: (&raw mut held).cast(),
    };
    // SAFETY: caller guarantees `routine` may be called with `context`; `guard` releases lock on unwind.
    let raw = unsafe {
        seh::call(
            routine as *const () as usize,
            [context as usize, 0, 0, 0],
            &guard,
        )
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "KSYNCHRONIZE_ROUTINE returns BOOLEAN in the low byte of the ABI return register"
    )]
    let result = raw as u8;
    // SAFETY: `acquire_spin_lock` succeeded above and `routine` returned normally.
    unsafe { release_spin_lock(interrupt, held.old_irql) };
    result
}

/// [`IoGetAffinityInterrupt`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetaffinityinterrupt):
/// the processors the interrupt may arrive on: the one it is sent to,
/// of group 0.
///
/// # Safety
/// `interrupt` is a connected interrupt object, or null; `affinity` is
/// valid for writes, or null.
pub(crate) unsafe extern "C" fn IoGetAffinityInterrupt(
    interrupt: *mut KINTERRUPT,
    affinity: *mut GROUP_AFFINITY,
) -> NTSTATUS {
    if interrupt.is_null() || affinity.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let number_slot = interrupt
        .wrapping_byte_add(core::mem::offset_of!(KINTERRUPT, Number))
        .cast::<u32>();
    // SAFETY: caller guarantees non-null `interrupt` is a connected interrupt object.
    let number = unsafe { number_slot.read() };
    let Some((group, in_group)) = super::super::smp::topology().number_from_index(number) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees non-null `affinity` is valid for writes.
    unsafe {
        affinity.write(GROUP_AFFINITY {
            Mask: 1usize << in_group,
            Group: group,
            Reserved: [0; 3],
        });
    }
    STATUS_SUCCESS
}
