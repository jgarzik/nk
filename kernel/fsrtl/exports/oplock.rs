//! WDK driver DDI exports extracted from `kernel/fsrtl/oplock.rs`.

#![allow(non_snake_case)]

use super::super::oplock::*;
use crate::kcore::seh::{self};
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use core::ffi::c_void;
use nk_fsrtl::oplock::CheckOp;
use nk_ntabi::io::{IO_STACK_LOCATION, IRP, IRP_MJ_FILE_SYSTEM_CONTROL};
use nk_ntabi::status::*;

/// [`FsRtlInitializeOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitializeoplock):
/// initialize an `OPLOCK` pointer to null (no-op if already zeroed, matching Windows).
///
/// # Safety
/// `oplock` is null or points to the file system's `OPLOCK` field.
pub(crate) unsafe extern "C" fn FsRtlInitializeOplock(oplock: *mut *mut c_void) {
    if !oplock.is_null() {
        // SAFETY: per caller contract.
        unsafe { oplock.write_unaligned(core::ptr::null_mut()) };
    }
}

/// [`FsRtlUninitializeOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializeoplock):
/// complete any pending oplock IRPs / waiters and free the internal state.
///
/// # Safety
/// `oplock` points to the file system's `OPLOCK` field.
pub(crate) unsafe extern "C" fn FsRtlUninitializeOplock(oplock: *mut *mut c_void) {
    if oplock.is_null() {
        return;
    }
    let (to_complete, to_wake, to_deref, boxed_ptr, empty_objects) = {
        let mut g = OPLOCK_LOCK.lock();
        // SAFETY: per caller contract.
        let ptr = unsafe { oplock.read_unaligned() };
        if ptr.is_null() {
            return;
        }
        // SAFETY: clear caller's `OPLOCK` field under `OPLOCK_LOCK`.
        unsafe { oplock.write_unaligned(core::ptr::null_mut()) };
        let addr = ptr.addr();
        if !g.objects.remove(&addr) {
            crate::debug::bugcheck(format_args!(
                "FsRtlUninitializeOplock: unknown OPLOCK object {ptr:p}"
            ));
        }
        let empty_objects = if g.objects.is_empty() {
            core::mem::take(&mut g.objects)
        } else {
            BTreeSet::new()
        };
        // SAFETY: `ptr` was allocated by `Box::into_raw` in `get_or_create_object`
        // and verified present in `g.objects`.
        let obj = unsafe { &mut *ptr.cast::<OplockObject>() };
        let breaks = obj.machine.uninitialize();
        // SAFETY: holding `OPLOCK_LOCK`.
        let irps = unsafe { collect_break_irps(obj, breaks) };
        // SAFETY: holding `OPLOCK_LOCK`.
        let waiters = unsafe { drain_claimable_waiters(obj) };
        let procs = core::mem::take(&mut obj.holder_procs);
        (
            irps,
            waiters,
            procs,
            ptr.cast::<OplockObject>(),
            empty_objects,
        )
    };
    drop(empty_objects);
    // SAFETY: `boxed_ptr` is unlinked from `g.objects` and `*oplock`.
    let boxed = unsafe { Box::from_raw(boxed_ptr) };
    seh::drop_on_unwind(
        (
            core::cell::RefCell::new(to_complete.into_iter()),
            core::cell::RefCell::new(to_wake.into_iter()),
            to_deref,
            boxed,
        ),
        |(completions, waiters, _procs, _boxed)| {
            loop {
                let Some((irp_ptr, bc)) = completions.borrow_mut().next() else {
                    break;
                };
                // SAFETY: claimed under `OPLOCK_LOCK`.
                unsafe { finish_one_break(irp_ptr, bc) };
            }
            loop {
                let Some(w) = waiters.borrow_mut().next() else {
                    break;
                };
                // SAFETY: drained under `OPLOCK_LOCK`.
                unsafe { wake_one_waiter(w) };
            }
        },
    );
}

/// [`FsRtlOplockFsctrl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockfsctrl).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live FSCTL IRP.
pub(crate) unsafe extern "C" fn FsRtlOplockFsctrl(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    open_count: u32,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { oplock_fsctrl(oplock, irp_ptr, open_count, 0) }
}

/// [`FsRtlOplockFsctrlEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockfsctrlex):
/// process oplock request and break-acknowledgement FSCTLs.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live FSCTL IRP.
pub(crate) unsafe extern "C" fn FsRtlOplockFsctrlEx(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    open_count: u32,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { oplock_fsctrl(oplock, irp_ptr, open_count, flags) }
}

/// [`FsRtlCheckOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckoplock).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live IRP.
pub(crate) unsafe extern "C" fn FsRtlCheckOplock(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            None,
            0,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlCheckOplockEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckoplockex).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live IRP.
pub(crate) unsafe extern "C" fn FsRtlCheckOplockEx(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            None,
            flags,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlCheckOplockEx2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckoplockex2):
/// 10-argument Win10+ oplock check with wait timeout and interim notify callback.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is a live IRP.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlCheckOplockEx2(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    _flags_ex2: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
    timeout: i64,
    notify_context: *mut c_void,
    notify_routine: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            None,
            flags,
            context,
            completion,
            post,
            timeout,
            notify_context,
            notify_routine,
        )
    }
}

/// [`FsRtlCheckUpperOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcheckupperoplock):
/// layered/redirector oplock state check (`rdbss.sys`). Delegates to
/// [`FsRtlCheckOplockEx`] with caller's `flags`; `_new_lower_oplock_state` is
/// unused while no lower filesystem oplock is stacked beneath `rdbss`.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp_ptr` is null or a live IRP.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlCheckUpperOplock(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    _new_lower_oplock_state: u32,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            None,
            flags,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlUpperOplockFsctrl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlupperoplockfsctrl):
/// layered/redirector oplock FSCTL handler (`rdbss.sys`). Delegates to
/// [`oplock_fsctrl`]; `_lower_oplock_state` is unused while no lower
/// filesystem oplock is stacked beneath `rdbss`.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp_ptr` is a live IRP.
pub(crate) unsafe extern "C" fn FsRtlUpperOplockFsctrl(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    open_count: u32,
    _lower_oplock_state: u32,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { oplock_fsctrl(oplock, irp_ptr, open_count, flags) }
}

/// [`FsRtlOplockBreakH`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockbreakh):
/// break any handle-caching (`Batch`, `Filter`, `RH`, `RWH`) oplocks on the file.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is null or a live IRP.
pub(crate) unsafe extern "C" fn FsRtlOplockBreakH(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            Some(CheckOp::BreakHandle),
            flags,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlOplockBreakToNone`](https://microsoft.github.io/windows-docs-rs/doc/windows/Wdk/Storage/FileSystem/fn.FsRtlOplockBreakToNone.html)
/// (`ntifs.h`). `IrpSp` is not read: the request's stack location is the
/// IRP's current one, as for `FsRtlOplockBreakToNoneEx`, which has no
/// such parameter.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is null or a live IRP.
pub(crate) unsafe extern "C" fn FsRtlOplockBreakToNone(
    oplock: *mut *mut c_void,
    _irp_sp: *mut IO_STACK_LOCATION,
    irp_ptr: *mut IRP,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            Some(CheckOp::BreakToNone),
            0,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlOplockBreakToNoneEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockbreaktononeex).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field; `irp` is null or a live IRP.
pub(crate) unsafe extern "C" fn FsRtlOplockBreakToNoneEx(
    oplock: *mut *mut c_void,
    irp_ptr: *mut IRP,
    flags: u32,
    context: *mut c_void,
    completion: *mut c_void,
    post: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe {
        check_or_break_impl(
            oplock,
            irp_ptr,
            Some(CheckOp::BreakToNone),
            flags,
            context,
            completion,
            post,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`FsRtlOplockIsFastIoPossible`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockisfastiopossible).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub(crate) unsafe extern "C" fn FsRtlOplockIsFastIoPossible(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.is_fast_io_possible()),
        None => 1,
    }
}

/// [`FsRtlCurrentOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcurrentoplock).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub(crate) unsafe extern "C" fn FsRtlCurrentOplock(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.has_any()),
        None => 0,
    }
}

/// [`FsRtlCurrentBatchOplock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcurrentbatchoplock).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub(crate) unsafe extern "C" fn FsRtlCurrentBatchOplock(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.has_batch()),
        None => 0,
    }
}

/// [`FsRtlCurrentOplockH`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcurrentoplockh).
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub(crate) unsafe extern "C" fn FsRtlCurrentOplockH(oplock: *const *mut c_void) -> u8 {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    match unsafe { get_object(&g, oplock) } {
        Some(obj) => u8::from(obj.machine.has_handle()),
        None => 0,
    }
}

/// [`FsRtlOplockGetAnyBreakOwnerProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockgetanybreakownerprocess):
/// return a referenced `PEPROCESS` for a holder whose oplock is currently breaking,
/// or null if no break is pending.
///
/// # Safety
/// `oplock` points to the FCB's `OPLOCK` field.
pub(crate) unsafe extern "C" fn FsRtlOplockGetAnyBreakOwnerProcess(
    oplock: *const *mut c_void,
) -> *mut c_void {
    let g = OPLOCK_LOCK.lock();
    // SAFETY: holding `OPLOCK_LOCK`.
    let Some(obj) = (unsafe { get_object(&g, oplock) }) else {
        return core::ptr::null_mut();
    };
    let Some(addr) = obj.machine.any_break_owner_process() else {
        return core::ptr::null_mut();
    };
    let Some(proc_ref) = obj
        .holder_procs
        .iter()
        .find(|p| p.as_ptr().addr() == crate::rt::usize_from_u64(addr))
    else {
        return core::ptr::null_mut();
    };
    // `obj.holder_procs` holds a live `ObRef<Process>` while `OPLOCK_LOCK` is
    // held; `clone_ref` is a lock-free atomic increment and caller must
    // `ObDereferenceObject` the returned pointer per WDK contract.
    proc_ref.clone_ref().into_typed_raw().cast()
}

/// [`FsRtlOplockIsSharedRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockissharedrequest).
///
/// # Safety
/// `irp` is an `IRP_MJ_FILE_SYSTEM_CONTROL` IRP at its current stack location.
pub(crate) unsafe extern "C" fn FsRtlOplockIsSharedRequest(irp_ptr: *mut IRP) -> u8 {
    if irp_ptr.is_null() {
        return 0;
    }
    // SAFETY: `irp_ptr` is a non-null live IRP.
    let irp = unsafe { &*irp_ptr };
    let loc_ptr: *const IO_STACK_LOCATION = irp.CurrentStackLocation;
    let sys_buf = irp.SystemBuffer;
    if loc_ptr.is_null() {
        return 0;
    }
    // SAFETY: `loc_ptr` is the non-null current `IO_STACK_LOCATION` of `irp_ptr`.
    let loc = unsafe { &*loc_ptr };
    if loc.MajorFunction != IRP_MJ_FILE_SYSTEM_CONTROL {
        return 0;
    }
    let code = param_u32(loc.Parameters[2]);
    match code {
        FSCTL_REQUEST_OPLOCK => {
            if sys_buf.is_null() || crate::rt::usize_from_u64(loc.Parameters[1]) < 8 {
                return 0;
            }
            let input = sys_buf.cast::<u32>();
            // SAFETY: `sys_buf` is non-null and at least 8 bytes (`2 * size_of::<u32>()`).
            let word = unsafe { input.wrapping_add(1).read_unaligned() };
            u8::from(word & 4 == 0)
        }
        FSCTL_REQUEST_OPLOCK_LEVEL_2 => 1,
        _ => 0,
    }
}

/// [`FsRtlOplockKeysEqual`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtloplockkeysequal):
/// compare the oplock keys associated with two file objects.
///
/// # Safety
/// `fo1` and `fo2` are null or live `FILE_OBJECT` pointers.
pub(crate) unsafe extern "C" fn FsRtlOplockKeysEqual(fo1: *mut c_void, fo2: *mut c_void) -> u8 {
    if fo1.is_null() || fo2.is_null() {
        return 0;
    }
    if fo1 == fo2 {
        return 1;
    }
    let _g = OPLOCK_LOCK.lock();
    // SAFETY: `fo1` is a non-null live `FILE_OBJECT`; `OPLOCK_LOCK` is held.
    let k1 = if let Some(e) = unsafe { crate::io::file::ext_raw(fo1.cast()) } {
        // SAFETY: `OPLOCK_LOCK` is held.
        let slot = unsafe { e.oplock_key_slot() };
        // SAFETY: `slot` points to `e`'s live oplock key guarded by `OPLOCK_LOCK`.
        unsafe { *slot }
    } else {
        None
    };
    // SAFETY: `fo2` is a non-null live `FILE_OBJECT`; `OPLOCK_LOCK` is held.
    let k2 = if let Some(e) = unsafe { crate::io::file::ext_raw(fo2.cast()) } {
        // SAFETY: `OPLOCK_LOCK` is held.
        let slot = unsafe { e.oplock_key_slot() };
        // SAFETY: `slot` points to `e`'s live oplock key guarded by `OPLOCK_LOCK`.
        unsafe { *slot }
    } else {
        None
    };
    match (k1, k2) {
        (Some(a), Some(b)) => u8::from(a == b),
        _ => 0,
    }
}
