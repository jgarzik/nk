//! WDK driver DDI exports extracted from `kernel/io/irp.rs`.

#![allow(non_snake_case)]

use super::super::irp::*;
use crate::debug;
use crate::kcore::seh::{DriverFn, Guard};
use crate::memory::pool;
use core::sync::atomic::Ordering;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoAllocateIrpEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirpex):
/// allocate an IRP with `stack_size` locations for `device_object`, adding an
/// extra stack location when `DO_DEVICE_IRP_REQUIRES_EXTENSION` (`0x0800_0000`)
/// is set. `_charge_quota` is ignored (NK does not enforce pool quota).
///
/// # Safety
/// `device_object` is null or a live `DEVICE_OBJECT`.
pub(crate) unsafe extern "C" fn IoAllocateIrpEx(
    device_object: *mut DEVICE_OBJECT,
    stack_size: i8,
    _charge_quota: u8,
) -> *mut IRP {
    if !(1..i8::MAX).contains(&stack_size) {
        return core::ptr::null_mut();
    }
    let mut needed = stack_size;
    let needs_ext = if device_object.is_null() {
        false
    } else if device_object.addr() == usize::MAX {
        // Windows 10 `IoAllocateIrpEx` accepts `(PDEVICE_OBJECT)-1` as a
        // sentinel requesting an IRP extension without a target device object.
        true
    } else {
        // SAFETY: `device_object` is non-null, non-sentinel, and live per caller contract.
        unsafe { (*device_object).Flags.load(Ordering::Acquire) & 0x0800_0000 != 0 }
    };
    if needs_ext {
        let Some(inc) = needed.checked_add(1).filter(|&n| n < i8::MAX) else {
            return core::ptr::null_mut();
        };
        needed = inc;
    }
    alloc(needed)
}

/// [`IoSetCompletionRoutineEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcompletionroutineex):
/// install a completion routine on the next stack location of `irp`, holding a
/// reference on `device` and pinning its driver image against unload until the
/// completion trampoline returns.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`; `irp` is a live `IRP` with a next stack
/// location available.
pub(crate) unsafe extern "C" fn IoSetCompletionRoutineEx(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
    completion_routine: Option<IO_COMPLETION_ROUTINE>,
    context: *mut core::ffi::c_void,
    invoke_on_success: u8,
    invoke_on_error: u8,
    invoke_on_cancel: u8,
) -> NTSTATUS {
    let Some(routine) = completion_routine else {
        return STATUS_INVALID_PARAMETER;
    };
    if device.is_null() || irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `irp` is a live `IRP` per caller contract.
    let irp_view = unsafe { DrvIrp::from_driver(irp) };
    let Some(next) = irp_view.next_location() else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut control = 0u8;
    if invoke_on_success != 0 {
        control |= SL_INVOKE_ON_SUCCESS;
    }
    if invoke_on_error != 0 {
        control |= SL_INVOKE_ON_ERROR;
    }
    if invoke_on_cancel != 0 {
        control |= SL_INVOKE_ON_CANCEL;
    }
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    let driver = unsafe { (*device).DriverObject };
    // SAFETY: `device` is a live OB `DEVICE_TYPE` object per caller contract.
    let dev_ref = unsafe { crate::object::object::ObRef::<DEVICE_OBJECT>::new_typed(device) };
    let pinned = super::super::driver::pin_completion(driver.addr());
    let Ok(block) = pool::PoolBox::try_new(
        TAG_COMPLETION_EX,
        CompletionEx {
            _device: dev_ref,
            driver,
            pinned,
            routine,
            context,
            control,
        },
    ) else {
        // `PoolBox::try_new` drops the moved `CompletionEx` value on OOM,
        // releasing both `_device` and the driver completion pin via `Drop`.
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    release_completion_ex_at(&next);
    let block = block.into_raw();
    // Always invoke the trampoline so the wrapper, device reference, and
    // driver unload pin are released even when the caller's condition does
    // not match.
    // SAFETY: `block` stays live in pool until `completion_ex_trampoline` or `release_completion_ex_at` frees it.
    unsafe {
        next.set_completion_routine(
            DriverFn::some(completion_ex_trampoline),
            block.cast(),
            SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL,
        );
    }
    STATUS_SUCCESS
}

/// `IofCompleteRequest` (`IoCompleteRequest`): the driver is done with
/// the IRP. Runs completion routines of the drivers above it, then
/// finishes the request and frees the IRP.
///
/// # Safety
/// `irp` must be a live IRP that the caller owns and has not completed.
#[deprecated(note = "NT export shim; interior code must call `io::irp::complete`")]
pub(crate) unsafe extern "C" fn IofCompleteRequest(irp: *mut IRP, priority_boost: i8) {
    // SAFETY: per the contract.
    unsafe { complete(irp, priority_boost) };
}

/// [`IoQueueThreadIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioqueuethreadirp):
/// associate `irp` with its owning thread (binding to the current thread if
/// unbound) and enroll it onto the thread's intrusive `irp_list` so
/// completion/free unlinks it and thread exit cancels any still-pending IRPs.
///
/// # Safety
/// `irp` is a live IRP allocated by `IoAllocateIrp` / `IoBuild*Request`.
pub(crate) unsafe extern "C" fn IoQueueThreadIrp(irp: *mut IRP) {
    if irp.is_null() {
        return;
    }
    // SAFETY: `irp` is a live IRP per caller contract.
    if unsafe { DrvIrp::from_driver(irp) }.thread().is_null() {
        // SAFETY: `irp` is a live IRP per caller contract.
        unsafe { bind_current_thread(irp) };
    }
    // SAFETY: `irp` is a live IRP whose `Thread` is bound.
    unsafe { enroll_thread_irp(irp, None) };
}

/// [`IoMakeAssociatedIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iomakeassociatedirp):
/// a request of `stack_size` locations associated with `master`, for
/// the same thread. The caller sets the master's `IrpCount`; the master
/// completes when its last associated request does.
///
/// # Safety
/// `master` is a live IRP.
pub(crate) unsafe extern "C" fn IoMakeAssociatedIrp(master: *mut IRP, stack_size: i8) -> *mut IRP {
    // SAFETY: per the contract.
    let master_view = unsafe { DrvIrp::from_driver(master) };
    make_associated_irp(&master_view, stack_size)
}

/// `IoMakeAssociatedIrpEx`: allocate an associated IRP like
/// [`IoMakeAssociatedIrp`], adding one extra stack location when `device`
/// requests it (`DO_DEVICE_INITIALIZING`-style extended flag `0x0800_0000`).
///
/// # Safety
/// `master` is a live IRP; `device` is null or a live `DEVICE_OBJECT`.
pub(crate) unsafe extern "C" fn IoMakeAssociatedIrpEx(
    master: *mut IRP,
    device: *mut DEVICE_OBJECT,
    stack_size: i8,
) -> *mut IRP {
    if stack_size <= 0 {
        return core::ptr::null_mut();
    }
    let mut needed = stack_size;
    // SAFETY: `device` is null or live per caller contract.
    if !device.is_null() && unsafe { (*device).Flags.load(Ordering::Acquire) & 0x0800_0000 != 0 } {
        needed = needed.saturating_add(1);
    }
    // SAFETY: per the contract.
    let master_view = unsafe { DrvIrp::from_driver(master) };
    make_associated_irp(&master_view, needed)
}

/// [`IoAllocateIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirp):
/// an IRP of a driver's own, with `stack_size` stack locations, or null.
/// Nothing is charged to a process: NK keeps no quota.
pub(crate) extern "C" fn IoAllocateIrp(stack_size: i8, _charge_quota: u8) -> *mut IRP {
    if !(1..i8::MAX).contains(&stack_size) {
        return core::ptr::null_mut();
    }
    alloc(stack_size)
}

/// [`IoFreeIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeirp).
///
/// # Safety
/// `irp` is an IRP from `IoAllocateIrp` that no driver still holds.
pub(crate) unsafe extern "C" fn IoFreeIrp(irp: *mut IRP) {
    // SAFETY: `irp` is a live IRP per caller contract.
    if unsafe { (*irp).Type } != IO_TYPE_IRP {
        debug::bugcheck(format_args!("IoFreeIrp: {irp:p} is not an IRP"));
    }
    // SAFETY: `irp` is an NK-allocated IRP no longer held by any driver.
    unsafe { free(irp) };
}

/// [`IoInitializeIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeirp):
/// make `packet_size` bytes of the caller's an IRP with `stack_size`
/// stack locations. Everything in them is cleared, the allocation
/// flags included, as on Windows.
///
/// # Safety
/// `irp` is writable for `packet_size` bytes, which no request uses.
pub(crate) unsafe extern "C" fn IoInitializeIrp(irp: *mut IRP, packet_size: u16, stack_size: i8) {
    // SAFETY: per the contract.
    unsafe { init(irp, packet_size, stack_size, true) };
}

/// [`IoReuseIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreuseirp):
/// make an IRP of the caller's ready to be sent again, with `status` as
/// its status. It keeps its size, its stack locations, its allocation flags
/// ([`REUSE_KEEPS`], per WDK `IoReuseIrp` / inbox driver observation,
/// `doc/BUGS.md`), and of its extensions the block and the activity id
/// (`irpext`).
///
/// # Safety
/// `irp` is an IRP of the caller's that no driver holds.
pub(crate) unsafe extern "C" fn IoReuseIrp(irp: *mut IRP, status: NTSTATUS) {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if view.irp_type() != IO_TYPE_IRP {
        debug::bugcheck(format_args!("IoReuseIrp: {irp:p} is not an IRP"));
    }
    if !view.cancel_routine_raw().is_null() {
        debug::bugcheck(format_args!(
            "IoReuseIrp: IRP {irp:p} still has a cancel routine"
        ));
    }
    let kept = view.allocation_flags() & REUSE_KEEPS;
    release_all_completion_ex(&view);
    let extension = super::super::irpext::before_reuse(&view);
    // SAFETY: `irp` is a live IRP owned by caller for reuse.
    let size = unsafe { (*irp).Size };
    // SAFETY: `irp` is owned by caller for reuse and writable for `size` bytes.
    unsafe { init(irp, size, view.stack_count(), true) };
    view.set_allocation_flags(kept);
    super::super::irpext::after_reuse(&view, extension);
    view.set_status(status);
}

/// [`IoCleanupIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocleanupirp):
/// release any kernel-side state (completion contexts, IRP extension) attached
/// to a driver-owned IRP initialized with `IoInitializeIrp`, without freeing
/// the IRP storage itself.
///
/// # Safety
/// `irp` is a valid IRP that no driver holds.
pub(crate) unsafe extern "C" fn IoCleanupIrp(irp: *mut IRP) {
    if irp.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if view.irp_type() != IO_TYPE_IRP {
        return;
    }
    // SAFETY: `irp` is exclusively owned by caller during cleanup.
    unsafe { untrack_irp(irp) };
    // SAFETY: `irp` is exclusively owned by caller during cleanup.
    if let Some(p) = unsafe { private(irp) } {
        // SAFETY: `p` is NK's trailing `Private` block for this cleaned-up IRP.
        unsafe { (*p).clear_targets() };
    }
    release_all_completion_ex(&view);
    super::super::irpext::freed(&view);
    view.clear_thread();
    // SAFETY: per the contract; mark invalid after cleanup.
    unsafe { (*irp).Type = 0 };
}

/// [`IoGetRequestorProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetrequestorprocess):
/// the process of the thread that made the request, or null for a
/// request no thread made (`Tail.Overlay.Thread` null: an IRP a driver
/// allocated itself). Resolution rules (per WDK `IoGetRequestorProcess`
/// and `_IRP` / `_KTHREAD` layouts in `ntkrnlmp.pdb`):
///
/// | The IRP | Answer |
/// | --- | --- |
/// | marked [`IRP_ISSUING_PROCESS_IN_OVERLAY`] | `Overlay`'s first word, less its low three bits, whatever the thread |
/// | no thread | null |
/// | `ApcEnvironment` original | the thread's own process (`KTHREAD.Process`) |
/// | `ApcEnvironment` attached | the process the thread is attached to (`KTHREAD.ApcState.Process`), as it stands now |
/// | any other `ApcEnvironment` | null |
///
/// Every thread of NK's is in the System process, so a request NK
/// sends for a thread answers `PsInitialSystemProcess`. No reference is
/// taken, as on Windows.
///
/// # Safety
/// `irp` is a live IRP, and its thread, if it names one, a live thread.
#[deprecated(note = "NT export shim; interior code must call `io::irp::requestor_process`")]
pub(crate) unsafe extern "C" fn IoGetRequestorProcess(
    irp: *mut IRP,
) -> *mut crate::process::process::Process {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    requestor_process(&view)
}

/// [`IofCallDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofcalldriver):
/// what `IoCallDriver` compiles to. A driver sends a request to another.
/// An exception the other's dispatch routine lets out passes through to
/// the sender's handlers, and NK holds nothing across the call.
///
/// # Safety
/// `device` is a live device object and `irp` a live IRP whose next
/// stack location the caller has set up.
pub(crate) unsafe extern "C" fn IofCallDriver(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { call_driver(device, irp, &Guard::Nothing) }
}

/// [`IoForwardIrpSynchronously`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioforwardirpsynchronously):
/// pass `irp` down to `device` with the caller's stack location copied
/// to the next, and wait for the drivers below to complete it. The
/// request comes back to the caller, its status in `IoStatus`, for the
/// caller to complete. FALSE, and nothing sent, if the request has no
/// location left below the current one.
///
/// # Safety
/// `device` is a live device object and `irp` a live IRP its caller
/// owns. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoForwardIrpSynchronously(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> u8 {
    crate::kcore::irql::expect_passive("IoForwardIrpSynchronously");
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let (Some(current), Some(next)) = (view.current_location(), view.next_location()) else {
        return 0;
    };
    next.copy_from(&current);
    // SAFETY: per the contract; `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { super::super::device::DevPtr::from_raw(device) };
    super::super::build::synchronous_call(&dev, &view);
    1
}

/// [`PoCallDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pocalldriver):
/// send a power request to the next driver. Per WDK documentation since
/// Windows Vista, `PoCallDriver` forwards directly to `IofCallDriver`.
///
/// # Safety
/// As [`IofCallDriver`].
pub(crate) unsafe extern "C" fn PoCallDriver(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { call_driver(device, irp, &Guard::Nothing) }
}

/// [`PoStartNextPowerIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-postartnextpowerirp):
/// nothing, since Windows Vista: the power manager no longer holds the
/// next power request back until a driver calls this. The pinned
/// kernel's returns at once.
pub(crate) extern "C" fn PoStartNextPowerIrp(_irp: *mut IRP) {}

/// [`IoAcquireCancelSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioacquirecancelspinlock):
/// take the cancel lock, raising the IRQL to `DISPATCH_LEVEL`; the level
/// before goes to `*irql`.
///
/// # Safety
/// `irql` points to room for a `KIRQL`.
pub(crate) unsafe extern "C" fn IoAcquireCancelSpinLock(irql: *mut u8) {
    let old = acquire_cancel_lock();
    // SAFETY: per the contract.
    unsafe { irql.write(old) };
}

/// [`IoReleaseCancelSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleasecancelspinlock):
/// release the cancel lock and set the IRQL to `irql`.
pub(crate) extern "C" fn IoReleaseCancelSpinLock(irql: u8) {
    release_cancel_lock(irql);
}

/// [`IoCancelIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocancelirp):
/// mark `irp` cancelled and, if it has a cancel routine, take it out and
/// call it, with the cancel lock held, for the routine to release.
/// Returns whether a routine was called.
///
/// # Safety
/// `irp` is a live IRP that will not be freed during the call.
#[deprecated(note = "NT export shim; interior code must call `io::irp::cancel_irp`")]
pub(crate) unsafe extern "C" fn IoCancelIrp(irp: *mut IRP) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { cancel_irp(irp) })
}
