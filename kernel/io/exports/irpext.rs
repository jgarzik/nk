//! WDK driver DDI exports extracted from `kernel/io/irpext.rs`.

#![allow(non_snake_case)]

use super::super::irp::DrvIrp;
use super::super::irpext::*;
use core::ffi::c_void;
use nk_ntabi::etw::GUID;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoGetActivityIdIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetactivityidirp):
/// the activity id the IRP was given; `STATUS_NOT_FOUND` if it has
/// none. NK's I/O manager gives none of its own: Windows gives one to
/// each request while I/O tracing is on, which it never is here
/// ([`IoIsActivityTracingEnabled`]).
///
/// # Safety
/// `irp` is a live IRP; `guid` is writable.
pub(crate) unsafe extern "C" fn IoGetActivityIdIrp(irp: *mut IRP, guid: *mut GUID) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(id) = get_activity_id(&view) else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: `guid` is writable per the contract.
    unsafe { guid.write_unaligned(id) };
    STATUS_SUCCESS
}

/// [`IoSetActivityIdIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetactivityidirp):
/// give the IRP an activity id. With no id given, Windows takes the
/// calling thread's own (`EtwActivityIdControl`), for the thread the
/// request is of only (`STATUS_NOT_SUPPORTED` for another); NK's
/// threads have no id of their own, so that fails as it does on
/// Windows for a system thread, and the IRP is left without one.
///
/// # Safety
/// `irp` is a live IRP the caller owns; `guid` is null or readable.
pub(crate) unsafe extern "C" fn IoSetActivityIdIrp(irp: *mut IRP, guid: *const GUID) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    // SAFETY: `guid` is null or readable per the contract.
    let id = (!guid.is_null()).then(|| unsafe { guid.read_unaligned() });
    set_activity_id(&view, id)
}

/// [`IoGetActivityIdThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetactivityidthread):
/// the activity id the running thread works under, or null.
pub(crate) extern "C" fn IoGetActivityIdThread() -> *const GUID {
    // SAFETY: the running thread's own field.
    unsafe { thread_activity().read() }
}

/// [`IoClearActivityIdThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioclearactivityidthread):
/// the running thread works under `original_id` again, which is what
/// `IoPropagateActivityIdToThread` handed back.
///
/// # Safety
/// `original_id` is null or a live `GUID` pointer returned by a prior
/// [`IoSetActivityIdThread`] / [`IoPropagateActivityIdToThread`] call.
pub(crate) unsafe extern "C" fn IoClearActivityIdThread(original_id: *const GUID) {
    // SAFETY: the running thread's own field.
    unsafe { thread_activity().write(original_id) };
}

/// [`IoSetActivityIdThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetactivityidthread):
/// associate `activity_id` with the current thread and return the previous one.
///
/// # Safety
/// `activity_id` is null or points to a live `GUID` that remains valid while
/// associated with the current thread.
pub(crate) unsafe extern "C" fn IoSetActivityIdThread(activity_id: *const GUID) -> *const GUID {
    // SAFETY: the running thread's own field.
    unsafe { thread_activity().replace(activity_id) }
}

/// [`IoPropagateActivityIdToThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iopropagateactivityidtothread):
/// the running thread works under the IRP's activity id, copied to
/// `propagated_id`, which the thread then points to; what it pointed
/// to before is handed back for `IoClearActivityIdThread`.
/// `STATUS_NOT_FOUND` if the IRP has no activity id.
///
/// # Safety
/// `irp` is a live IRP; `propagated_id` is writable and stays so until
/// the thread's id is cleared; `original_id` is writable.
pub(crate) unsafe extern "C" fn IoPropagateActivityIdToThread(
    irp: *mut IRP,
    propagated_id: *mut GUID,
    original_id: *mut *const GUID,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(id) = get_activity_id(&view) else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: caller guarantees `propagated_id` is writable.
    unsafe { propagated_id.write_unaligned(id) };
    let slot = thread_activity();
    // SAFETY: `slot` points to the running thread's `ActivityId` pointer.
    let before = unsafe { slot.read() };
    // SAFETY: `propagated_id` stays valid until the thread's activity id is cleared.
    unsafe { slot.write(propagated_id) };
    // SAFETY: caller guarantees `original_id` is writable.
    unsafe { original_id.write_unaligned(before) };
    STATUS_SUCCESS
}

/// [`IoIsActivityTracingEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioisactivitytracingenabled):
/// no. Windows says yes while a trace session listens to the I/O
/// manager's own provider; NK has no session.
pub(crate) extern "C" fn IoIsActivityTracingEnabled() -> u8 {
    0
}

/// [`IoGetGenericIrpExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetgenericirpextension):
/// the first `size` bytes of the IRP's generic extension, which holds
/// four (`STATUS_INVALID_PARAMETER` for more); `STATUS_NOT_FOUND` if
/// the IRP has none.
///
/// # Safety
/// `irp` is a live IRP; `data` is writable for `size` bytes.
pub(crate) unsafe extern "C" fn IoGetGenericIrpExtension(
    irp: *mut IRP,
    data: *mut u8,
    size: u16,
) -> NTSTATUS {
    if usize::from(size) > IRP_GENERIC_EXTENSION_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(bytes) = get_generic_extension(&view) else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: per the contract; `data` is writable for `size` bytes.
    unsafe { core::ptr::copy(bytes.as_ptr(), data, usize::from(size)) };
    STATUS_SUCCESS
}

/// [`IoSetGenericIrpExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetgenericirpextension):
/// write the first `size` bytes of the IRP's generic extension, of at
/// most four (`STATUS_INVALID_PARAMETER`). Unless `overwrite`, an IRP
/// that has one already keeps it (`STATUS_ALREADY_COMMITTED`).
///
/// # Safety
/// `irp` is a live IRP the caller owns; `data` is readable for `size`
/// bytes.
pub(crate) unsafe extern "C" fn IoSetGenericIrpExtension(
    irp: *mut IRP,
    data: *const u8,
    size: u16,
    overwrite: u8,
) -> NTSTATUS {
    let n = usize::from(size);
    if n > IRP_GENERIC_EXTENSION_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let mut buf = [0u8; IRP_GENERIC_EXTENSION_SIZE];
    if n > 0 {
        // SAFETY: per the contract; `data` is readable for `n` bytes.
        unsafe { core::ptr::copy_nonoverlapping(data, buf.as_mut_ptr(), n) };
    }
    set_generic_extension(&view, &buf[..n], overwrite != 0)
}

/// Propagate selected IRP extension fields from `source` to `target`.
///
/// # Safety
/// Both are live IRPs; the caller owns `target`.
pub(crate) unsafe extern "C" fn IoPropagateIrpExtensionEx(
    source: *mut IRP,
    target: *mut IRP,
    _tracked_offset: i64,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let src = unsafe { DrvIrp::from_driver(source) };
    // SAFETY: per the contract.
    let dst = unsafe { DrvIrp::from_driver(target) };
    propagate_extension(&src, &dst, flags)
}

/// [`IoPropagateIrpExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iopropagateirpextension):
/// [`IoPropagateIrpExtensionEx`] with no offset.
///
/// # Safety
/// As [`IoPropagateIrpExtensionEx`].
pub(crate) unsafe extern "C" fn IoPropagateIrpExtension(
    source: *mut IRP,
    target: *mut IRP,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let src = unsafe { DrvIrp::from_driver(source) };
    // SAFETY: per the contract.
    let dst = unsafe { DrvIrp::from_driver(target) };
    propagate_extension(&src, &dst, flags)
}

/// [`IoGetIoAttributionHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetioattributionhandle):
/// the handle under which the request's disk I/O is attributed to a
/// process, if the IRP carries one. NK attributes no I/O, so no IRP
/// does: `STATUS_NOT_FOUND`, Windows' answer for such an IRP.
///
/// # Safety
/// `irp` is a live IRP; `handle` is writable.
pub(crate) unsafe extern "C" fn IoGetIoAttributionHandle(
    irp: *mut IRP,
    handle: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_DISK_IO_ATTRIBUTION) {
        return STATUS_NOT_FOUND;
    }
    let slot = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(
            IOP_IRP_EXTENSION,
            DiskIoAttributionHandle
        ))
        .cast::<*mut c_void>();
    // SAFETY: `block(&view)` is live because `has` succeeded.
    let attr = unsafe { slot.read() };
    // SAFETY: caller guarantees `handle` is writable.
    unsafe { handle.write_unaligned(attr) };
    STATUS_SUCCESS
}

/// [`IoGetAdapterCryptoEngineExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetadaptercryptoengineextension):
/// the crypto parameters a file system put in the IRP for the
/// adapter's engine. No component of NK puts any:
/// `STATUS_NOT_FOUND`, Windows' answer for such an IRP.
///
/// # Safety
/// `irp` is a live IRP; `parameters` is writable.
pub(crate) unsafe extern "C" fn IoGetAdapterCryptoEngineExtension(
    irp: *mut IRP,
    parameters: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_ADAPTER_CRYPTO) {
        return STATUS_NOT_FOUND;
    }
    let params = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<c_void>();
    // SAFETY: caller guarantees `parameters` is writable.
    unsafe { parameters.write_unaligned(params) };
    STATUS_SUCCESS
}

/// [`IoGetFsZeroingOffset`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetfszeroingoffset):
/// the offset from which a file system must zero a read's buffer, if
/// whoever issued the request asked for it (its zeroing-offset
/// extension); else `STATUS_NOT_FOUND`, as on Windows.
///
/// # Safety
/// `irp` is a live IRP; `offset` is writable.
pub(crate) unsafe extern "C" fn IoGetFsZeroingOffset(irp: *mut IRP, offset: *mut u32) -> NTSTATUS {
    // SAFETY: per the contract; the block holds the extension.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_FS_ZEROING_OFFSET) {
        return STATUS_NOT_FOUND;
    }
    let slot = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<u32>();
    // SAFETY: `block(&view)` is live because `has` succeeded.
    let val = unsafe { slot.read() };
    // SAFETY: caller guarantees `offset` is writable.
    unsafe { offset.write_unaligned(val) };
    STATUS_SUCCESS
}

/// [`IoSetFsZeroingOffset`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetfszeroingoffset):
/// record the offset in the request's zeroing-offset extension, if it
/// has one; else `STATUS_NOT_FOUND`, as on Windows.
///
/// # Safety
/// `irp` is a live IRP the caller owns.
pub(crate) unsafe extern "C" fn IoSetFsZeroingOffset(irp: *mut IRP, offset: u32) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_FS_ZEROING_OFFSET) {
        return STATUS_NOT_FOUND;
    }
    let slot = block(&view)
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<u32>();
    // SAFETY: `block(&view)` is live because `has` succeeded.
    unsafe { slot.write(offset) };
    STATUS_SUCCESS
}

/// [`IoSetFsZeroingOffsetRequired`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetfszeroingoffsetrequired):
/// allocate/mark a zeroing-offset extension on `irp` if not already present.
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoSetFsZeroingOffsetRequired(irp: *mut IRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if has(&view, IRP_EXTENSION_FS_ZEROING_OFFSET) {
        return STATUS_SUCCESS;
    }
    if allocate(&view, IRP_EXTENSION_FS_ZEROING_OFFSET).is_none() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATUS_SUCCESS
}

/// `IoSetFsTrackOffsetState`: attach or update the filesystem offset-tracking
/// extension (`IRP_EXTENSION_FS_TRACK_OFFSET`) on `irp`, recording `context`
/// and `callback` in `IOP_IRP_EXTENSION.Parameters[0..2]`.
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoSetFsTrackOffsetState(
    irp: *mut IRP,
    context: *mut c_void,
    callback: *mut c_void,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(Place::Block(ext)) = allocate(&view, IRP_EXTENSION_FS_TRACK_OFFSET) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let param0 = ext
        .wrapping_byte_add(core::mem::offset_of!(IOP_IRP_EXTENSION, Parameters))
        .cast::<u64>();
    // SAFETY: `ext` is a live extension block allocated for `irp`.
    unsafe { param0.write(context.addr() as u64) };
    let param1 = param0.wrapping_add(1);
    // SAFETY: `ext.Parameters` has at least two `u64` elements.
    unsafe { param1.write(callback.addr() as u64) };
    STATUS_SUCCESS
}

/// `IoClearFsTrackOffsetState`: remove the filesystem offset-tracking
/// extension from `irp`, or return `STATUS_NOT_FOUND` if absent.
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoClearFsTrackOffsetState(irp: *mut IRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if !has(&view, IRP_EXTENSION_FS_TRACK_OFFSET) {
        return STATUS_NOT_FOUND;
    }
    release(&view, Some(IRP_EXTENSION_FS_TRACK_OFFSET), false);
    STATUS_SUCCESS
}

/// `IoIrpHasFsTrackOffsetExtensionType`: return `1` if `irp` carries an
/// `IRP_EXTENSION_FS_TRACK_OFFSET` extension, else `0`.
///
/// # Safety
/// `irp` is null or a live IRP.
pub(crate) unsafe extern "C" fn IoIrpHasFsTrackOffsetExtensionType(irp: *const IRP) -> u8 {
    if irp.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `has` only reads `irp`.
    let view = unsafe { DrvIrp::from_driver(irp.cast_mut()) };
    u8::from(has(&view, IRP_EXTENSION_FS_TRACK_OFFSET))
}

/// [`IoTransferActivityId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iotransferactivityid):
/// log an ETW activity-ID transfer event between two activity IDs. When I/O
/// activity tracing is disabled (as on NK), this is a no-op.
pub(crate) extern "C" fn IoTransferActivityId(_dest: *const GUID, _src: *const GUID) {}
