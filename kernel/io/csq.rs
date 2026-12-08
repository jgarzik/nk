//! Cancel-safe queues: `IoCsqInitialize` and its `Ex` form,
//! `IoCsqInsertIrp` and its `Ex` form, `IoCsqRemoveNextIrp`.
//!
//! A driver that holds requests must let each be cancelled, and the
//! race between cancelling one and taking it off the queue is easy to
//! get wrong. Here the driver supplies only a queue and a lock, as
//! callbacks; the I/O manager sets and clears the cancel routine around
//! them. See [Cancel-Safe IRP Queues](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues).
//!
//! While a request is queued, its fourth driver-context pointer names
//! the queue, or the caller's `IO_CSQ_IRP_CONTEXT` if it gave one; the
//! two are told apart by their first field.

#![allow(non_snake_case)]

use super::irp::DrvIrp;
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// Forget that `irp` is queued: clear its context pointer and, if the
/// caller gave a context block, that block's pointer to the request.
fn unmark(irp: &DrvIrp<'_>) {
    let marked = irp.driver_context(3);
    if !marked.is_null() {
        // SAFETY: non-null `marked` names a queue or context block whose first `u32` identifies its type.
        let ty = unsafe { marked.cast::<u32>().read() };
        if ty == IO_TYPE_CSQ_IRP_CONTEXT {
            let irp_slot = marked
                .wrapping_byte_add(core::mem::offset_of!(IO_CSQ_IRP_CONTEXT, Irp))
                .cast::<*mut IRP>();
            // SAFETY: `marked` was verified to be an `IO_CSQ_IRP_CONTEXT` whose `Irp` slot is writable.
            unsafe { irp_slot.write(core::ptr::null_mut()) };
        }
    }
    irp.clear_driver_context(3);
}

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

/// The queue's callbacks, read out of the driver's structure.
struct Callbacks {
    /// The insert routine, which returns a status if `ex`.
    insert: usize,
    ex: bool,
    remove: DriverFn<CSQ_REMOVE>,
    peek: DriverFn<CSQ_PEEK>,
    acquire: DriverFn<CSQ_ACQUIRE>,
    release: DriverFn<CSQ_RELEASE>,
    complete: DriverFn<CSQ_COMPLETE>,
}

/// Each calls the driver's callback. The I/O manager holds nothing of
/// its own across one (the queue's lock is the driver's, taken and
/// released by its callbacks), so an unwind through it owes nothing.
impl Callbacks {
    /// # Safety
    /// `routine` is one of the queue's callbacks and `args` are what it
    /// takes.
    unsafe fn call(routine: usize, args: [usize; 4]) -> usize {
        // SAFETY: per the contract.
        unsafe { seh::call(routine, args, &Guard::Nothing) }
    }

    /// The driver's `CsqInsertIrp`, or its `Ex` form with `context`:
    /// what the latter returned, success for the former.
    ///
    /// # Safety
    /// As the driver's routine.
    unsafe fn insert(&self, csq: *mut IO_CSQ, irp: *mut IRP, context: *mut c_void) -> NTSTATUS {
        // SAFETY: per the contract.
        let status =
            unsafe { Self::call(self.insert, [csq.addr(), irp.addr(), context.addr(), 0]) };
        if self.ex {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Windows ABI returns 32-bit NTSTATUS in the low 32 bits of the return register"
            )]
            {
                status as NTSTATUS
            }
        } else {
            STATUS_SUCCESS
        }
    }

    /// # Safety
    /// As the driver's `CsqRemoveIrp`.
    unsafe fn remove(&self, csq: *mut IO_CSQ, irp: *mut IRP) {
        // SAFETY: per the contract.
        let _ = unsafe { self.remove.call((csq, irp), &Guard::Nothing) };
    }

    /// # Safety
    /// As the driver's `CsqPeekNextIrp`.
    unsafe fn peek(&self, csq: *mut IO_CSQ, irp: *mut IRP, context: *mut c_void) -> *mut IRP {
        // SAFETY: per the contract.
        unsafe { self.peek.call((csq, irp, context), &Guard::Nothing) }
            .unwrap_or(core::ptr::null_mut())
    }

    /// # Safety
    /// As the driver's `CsqAcquireLock`.
    unsafe fn acquire(&self, csq: *mut IO_CSQ, irql: *mut u8) {
        // SAFETY: per the contract.
        let _ = unsafe { self.acquire.call((csq, irql), &Guard::Nothing) };
    }

    /// # Safety
    /// As the driver's `CsqReleaseLock`.
    unsafe fn release(&self, csq: *mut IO_CSQ, irql: u8) {
        // SAFETY: per the contract.
        let _ = unsafe { self.release.call((csq, irql), &Guard::Nothing) };
    }

    /// # Safety
    /// As the driver's `CsqCompleteCanceledIrp`.
    unsafe fn complete(&self, csq: *mut IO_CSQ, irp: *mut IRP) {
        // SAFETY: per the contract.
        let _ = unsafe { self.complete.call((csq, irp), &Guard::Nothing) };
    }
}

fn callbacks(queue: IO_CSQ, csq_addr: usize) -> Callbacks {
    let insert = queue.CsqInsertIrp.addr();
    if insert == 0
        || queue.CsqRemoveIrp.is_none()
        || queue.CsqPeekNextIrp.is_none()
        || queue.CsqAcquireLock.is_none()
        || queue.CsqReleaseLock.is_none()
        || queue.CsqCompleteCanceledIrp.is_none()
    {
        crate::debug::bugcheck(format_args!(
            "IoCsq: {csq_addr:#x} is not an initialized cancel-safe queue"
        ));
    }
    Callbacks {
        insert,
        ex: queue.Type == IO_TYPE_CSQ_EX,
        remove: queue.CsqRemoveIrp,
        peek: queue.CsqPeekNextIrp,
        acquire: queue.CsqAcquireLock,
        release: queue.CsqReleaseLock,
        complete: queue.CsqCompleteCanceledIrp,
    }
}

/// The cancel routine of every queued request. Entered with the cancel
/// spin lock held.
///
/// # Safety
/// Called by `IoCancelIrp`, for a request `IoCsqInsertIrp` queued.
unsafe extern "C" fn cancelled(_device: *mut DEVICE_OBJECT, irp: *mut IRP) {
    // SAFETY: called by `IoCancelIrp` for a request `IoCsqInsertIrp`
    // queued: its context pointer names the queue, or a context block
    // that does. The queue's lock is what excludes the insert and the
    // removal; the cancel lock is not needed and is let go first.
    let view = unsafe { DrvIrp::from_driver(irp) };
    super::irp::release_cancel_lock(view.cancel_irql());
    let marked = view.driver_context(3);
    // SAFETY: `marked` points to a live `IO_CSQ` or `IO_CSQ_IRP_CONTEXT` whose leading `u32` is its type.
    let ty = unsafe { marked.cast::<u32>().read() };
    let csq = if ty == IO_TYPE_CSQ_IRP_CONTEXT {
        let csq_slot = marked
            .wrapping_byte_add(core::mem::offset_of!(IO_CSQ_IRP_CONTEXT, Csq))
            .cast::<*mut IO_CSQ>();
        // SAFETY: `marked` is a live `IO_CSQ_IRP_CONTEXT` with an initialized `Csq` pointer.
        unsafe { csq_slot.read() }
    } else {
        marked.cast::<IO_CSQ>()
    };
    // SAFETY: `csq` points to an initialized `IO_CSQ`.
    let raw_csq = unsafe { csq.read_unaligned() };
    let queue = callbacks(raw_csq, csq.addr());
    let mut irql = 0;
    // SAFETY: `csq` is an initialized queue and `irql` is writable.
    unsafe { queue.acquire(csq, &raw mut irql) };
    // SAFETY: queue lock is held and `irp` belongs to `csq`.
    unsafe { queue.remove(csq, irp) };
    unmark(&view);
    // SAFETY: balances `queue.acquire` above with the saved `irql`.
    unsafe { queue.release(csq, irql) };
    // SAFETY: `irp` was removed from `csq` and is ready for cancel completion.
    unsafe { queue.complete(csq, irp) };
}

/// Queue `irp` into `csq`, marking it pending and cancellable.
///
/// # Safety
/// `csq` is an initialized queue; `irp` is being dispatched to the caller;
/// `context` is null or writable for an `IO_CSQ_IRP_CONTEXT`; `insert_context`
/// is what the queue's insert routine expects.
unsafe fn insert_irp(
    csq: *mut IO_CSQ,
    irp: *mut IRP,
    context: *mut IO_CSQ_IRP_CONTEXT,
    insert_context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `irp` is a live `IRP` being dispatched.
    let view = unsafe { DrvIrp::from_driver(irp) };
    // SAFETY: caller guarantees `csq` points to an initialized `IO_CSQ`.
    let raw_csq = unsafe { csq.read_unaligned() };
    let queue = callbacks(raw_csq, csq.addr());
    if context.is_null() {
        // SAFETY: `csq` stays live while `irp` is queued.
        unsafe { view.set_driver_context(3, csq.cast()) };
    } else {
        let ctx_val = IO_CSQ_IRP_CONTEXT {
            Type: IO_TYPE_CSQ_IRP_CONTEXT,
            Irp: irp,
            Csq: csq,
        };
        // SAFETY: caller guarantees non-null `context` is writable for `IO_CSQ_IRP_CONTEXT`.
        unsafe { context.write_unaligned(ctx_val) };
        // SAFETY: `context` stays live while `irp` is queued.
        unsafe { view.set_driver_context(3, context.cast()) };
    }
    let mut irql = 0;
    // SAFETY: `csq` is an initialized queue and `irql` is writable.
    unsafe { queue.acquire(csq, &raw mut irql) };
    // SAFETY: queue lock is held; `irp` and `insert_context` satisfy the queue's insert contract.
    let status = unsafe { queue.insert(csq, irp, insert_context) };
    if status < 0 {
        // SAFETY: balances `queue.acquire` above with the saved `irql`.
        unsafe { queue.release(csq, irql) };
        return status;
    }
    // `IoMarkIrpPending`.
    if let Some(loc) = view.current_location() {
        loc.or_control(SL_PENDING_RETURNED);
    }
    // SAFETY: `irp` is live and `cancelled` is a valid `DRIVER_CANCEL` routine.
    let installed = unsafe { super::irp::install_cancel_routine(irp, cancelled) };
    if installed == super::irp::CancelInstall::AlreadyCancelled {
        // SAFETY: queue lock is held and `irp` was just inserted into `csq`.
        unsafe { queue.remove(csq, irp) };
        unmark(&view);
        // SAFETY: balances `queue.acquire` above with the saved `irql`.
        unsafe { queue.release(csq, irql) };
        // SAFETY: `irp` was removed from `csq` and is ready for cancel completion.
        unsafe { queue.complete(csq, irp) };
    } else {
        // SAFETY: balances `queue.acquire` above with the saved `irql`.
        unsafe { queue.release(csq, irql) };
    }
    status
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
        unsafe { super::irp::clear_cancel_routine(irp) }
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
        let cleared = unsafe { super::irp::clear_cancel_routine(irp) };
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

/// The WDM version this kernel implements: that of Windows 10.
const WDM_VERSION: (u8, u8) = (6, 0);

/// [`IoIsWdmVersionAvailable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioiswdmversionavailable):
/// whether the kernel offers at least the given WDM version.
pub(crate) extern "C" fn IoIsWdmVersionAvailable(major: u8, minor: u8) -> u8 {
    u8::from((major, minor) <= WDM_VERSION)
}
