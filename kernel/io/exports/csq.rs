//! WDK driver DDI exports extracted from `kernel/io/csq.rs`.

#![allow(non_snake_case)]

use super::super::csq::*;
use super::super::irp::DrvIrp;
use crate::kcore::seh::DriverFn;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoCsqInitialize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitialize).
///
/// # Safety
/// `csq` is writable for an `IO_CSQ`.
pub(crate) unsafe extern "C" fn IoCsqInitialize(
    csq: *mut IO_CSQ,
    insert: CSQ_INSERT,
    remove: CSQ_REMOVE,
    peek: CSQ_PEEK,
    acquire: CSQ_ACQUIRE,
    release: CSQ_RELEASE,
    complete: CSQ_COMPLETE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        csq.write_unaligned(IO_CSQ {
            Type: IO_TYPE_CSQ,
            CsqInsertIrp: insert as *mut c_void,
            CsqRemoveIrp: DriverFn::some(remove),
            CsqPeekNextIrp: DriverFn::some(peek),
            CsqAcquireLock: DriverFn::some(acquire),
            CsqReleaseLock: DriverFn::some(release),
            CsqCompleteCanceledIrp: DriverFn::some(complete),
            ReservePointer: core::ptr::null_mut(),
        });
    }
    STATUS_SUCCESS
}

/// [`IoCsqInitializeEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitializeex):
/// as `IoCsqInitialize`, with an insert routine that may refuse the
/// request (`IoCsqInsertIrpEx`).
///
/// # Safety
/// `csq` is writable for an `IO_CSQ`.
pub(crate) unsafe extern "C" fn IoCsqInitializeEx(
    csq: *mut IO_CSQ,
    insert: CSQ_INSERT_EX,
    remove: CSQ_REMOVE,
    peek: CSQ_PEEK,
    acquire: CSQ_ACQUIRE,
    release: CSQ_RELEASE,
    complete: CSQ_COMPLETE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        csq.write_unaligned(IO_CSQ {
            Type: IO_TYPE_CSQ_EX,
            CsqInsertIrp: insert as *mut c_void,
            CsqRemoveIrp: DriverFn::some(remove),
            CsqPeekNextIrp: DriverFn::some(peek),
            CsqAcquireLock: DriverFn::some(acquire),
            CsqReleaseLock: DriverFn::some(release),
            CsqCompleteCanceledIrp: DriverFn::some(complete),
            ReservePointer: core::ptr::null_mut(),
        });
    }
    STATUS_SUCCESS
}

/// [`IoCsqInsertIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirp):
/// queue a request, mark it pending and make it cancellable. A request
/// already cancelled is taken straight off again and completed as
/// cancelled.
///
/// # Safety
/// `csq` is an initialized queue; `irp` a request being dispatched to
/// the caller; `context` null or writable for an `IO_CSQ_IRP_CONTEXT`.
pub(crate) unsafe extern "C" fn IoCsqInsertIrp(
    csq: *mut IO_CSQ,
    irp: *mut IRP,
    context: *mut IO_CSQ_IRP_CONTEXT,
) {
    // SAFETY: per the contract.
    unsafe { insert_irp(csq, irp, context, core::ptr::null_mut()) };
}

/// [`IoCsqInsertIrpEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirpex):
/// as `IoCsqInsertIrp`, handing `insert_context` to an `Ex` queue's
/// insert routine. If that routine fails, the request is not marked
/// pending or made cancellable, and its status is returned; the
/// request's mark of its queue is left as it is, as Windows leaves it.
///
/// # Safety
/// As `IoCsqInsertIrp`; `insert_context` is what the queue's insert
/// routine takes.
pub(crate) unsafe extern "C" fn IoCsqInsertIrpEx(
    csq: *mut IO_CSQ,
    irp: *mut IRP,
    context: *mut IO_CSQ_IRP_CONTEXT,
    insert_context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { insert_irp(csq, irp, context, insert_context) }
}

/// [`IoCsqRemoveIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremoveirp):
/// remove the specific request named by `context` from `csq`, returning it if
/// it was still queued and not already being cancelled, or null otherwise.
///
/// # Safety
/// `csq` is an initialized queue; `context` is an `IO_CSQ_IRP_CONTEXT`
/// previously passed to `IoCsqInsertIrp` / `IoCsqInsertIrpEx`.
pub(crate) unsafe extern "C" fn IoCsqRemoveIrp(
    csq: *mut IO_CSQ,
    context: *mut IO_CSQ_IRP_CONTEXT,
) -> *mut IRP {
    if csq.is_null() || context.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `csq` points to an initialized `IO_CSQ`.
    let raw_csq = unsafe { csq.read_unaligned() };
    let queue = callbacks(raw_csq, csq.addr());
    let mut irql = 0;
    // SAFETY: `csq` is an initialized queue and `irql` is writable.
    unsafe { queue.acquire(csq, &raw mut irql) };
    let irp_slot = context
        .wrapping_byte_add(core::mem::offset_of!(IO_CSQ_IRP_CONTEXT, Irp))
        .cast::<*mut IRP>();
    // SAFETY: `context.Irp` is readable under the queue's lock.
    let irp = unsafe { irp_slot.read_unaligned() };
    let cleared = !irp.is_null() && {
        // SAFETY: non-null `irp` is live under the queue's lock.
        unsafe { super::super::irp::clear_cancel_routine(irp) }
    };
    let removed = if cleared {
        // SAFETY: queue lock is held and `irp` is still queued in `csq`.
        unsafe { queue.remove(csq, irp) };
        // SAFETY: `irp` is live after removal under the queue's lock.
        let view = unsafe { DrvIrp::from_driver(irp) };
        unmark(&view);
        irp
    } else {
        core::ptr::null_mut()
    };
    // SAFETY: balances `queue.acquire` above with the saved `irql`.
    unsafe { queue.release(csq, irql) };
    removed
}

/// [`IoCsqRemoveNextIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremovenextirp):
/// take the first request off the queue that matches `peek_context`
/// and is not being cancelled; null if there is none.
///
/// # Safety
/// `csq` is an initialized queue.
pub(crate) unsafe extern "C" fn IoCsqRemoveNextIrp(
    csq: *mut IO_CSQ,
    peek_context: *mut c_void,
) -> *mut IRP {
    // SAFETY: caller guarantees `csq` points to an initialized `IO_CSQ`.
    let raw_csq = unsafe { csq.read_unaligned() };
    let queue = callbacks(raw_csq, csq.addr());
    let mut irql = 0;
    // SAFETY: `csq` is an initialized queue and `irql` is writable.
    unsafe { queue.acquire(csq, &raw mut irql) };
    let mut irp = core::ptr::null_mut();
    loop {
        // SAFETY: queue lock is held; `peek` walks queued IRPs matching `peek_context`.
        irp = unsafe { queue.peek(csq, irp, peek_context) };
        if irp.is_null() {
            break;
        }
        // Its cancel routine already taken: it is being cancelled,
        // and belongs to the canceller.
        // SAFETY: `irp` returned by `peek` is live while the queue's lock is held.
        let cleared = unsafe { super::super::irp::clear_cancel_routine(irp) };
        if !cleared {
            continue;
        }
        // SAFETY: queue lock is held and `irp` is queued in `csq`.
        unsafe { queue.remove(csq, irp) };
        // SAFETY: `irp` is live after removal under the queue's lock.
        let view = unsafe { DrvIrp::from_driver(irp) };
        unmark(&view);
        break;
    }
    // SAFETY: balances `queue.acquire` above with the saved `irql`.
    unsafe { queue.release(csq, irql) };
    irp
}

/// [`IoIsWdmVersionAvailable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioiswdmversionavailable):
/// whether the kernel offers at least the given WDM version.
pub(crate) extern "C" fn IoIsWdmVersionAvailable(major: u8, minor: u8) -> u8 {
    u8::from((major, minor) <= WDM_VERSION)
}
