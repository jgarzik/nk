//! Per-stream, per-file, and per-file-object filter contexts and the Filter
//! Manager call table (`FsRtl*Per*Context*`, `FsRtlRegisterFltMgrCalls`).

#![allow(non_snake_case)]

use super::{lock_contexts, unlock_contexts};
use crate::ex::pushlock::{PassiveRank, PushLock};
use crate::ke::seh::{self, Guard};
use crate::mm::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_ntabi::fsrtl::{
    FSRTL_ADVANCED_FCB_HEADER, FSRTL_FLAG_ADVANCED_HEADER, FSRTL_FLAG2_SUPPORTS_FILTER_CONTEXTS,
    FSRTL_PER_FILE_CONTEXT, FSRTL_PER_FILEOBJECT_CONTEXT, FSRTL_PER_STREAM_CONTEXT,
};
use nk_ntabi::io::FILE_OBJECT;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::status::*;

const TAG_PFCTX: u32 = u32::from_le_bytes(*b"FsFc");

/// Filter Manager callback dispatch table registered by `fltmgr.sys`.
static FLTMGR_CALLS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

/// `FsRtlRegisterFltMgrCalls`: record `fltmgr.sys`'s kernel callback table.
pub extern "C" fn FsRtlRegisterFltMgrCalls(calls: *const c_void) {
    FLTMGR_CALLS.swap(calls.cast_mut(), Ordering::AcqRel);
}

/// True when `header` is an advanced FCB header that supports filter contexts.
///
/// # Safety
/// `header` is null or a live `FSRTL_ADVANCED_FCB_HEADER`.
unsafe fn stream_supported(header: *mut FSRTL_ADVANCED_FCB_HEADER) -> bool {
    if header.is_null() {
        return false;
    }
    // SAFETY: caller contract for advanced FCB headers.
    unsafe {
        (*header).Common.Flags & FSRTL_FLAG_ADVANCED_HEADER != 0
            && (*header).Common.Flags2 & FSRTL_FLAG2_SUPPORTS_FILTER_CONTEXTS != 0
    }
}

fn matches(
    ctx_owner: *mut c_void,
    ctx_inst: *mut c_void,
    owner: *mut c_void,
    inst: *mut c_void,
) -> bool {
    let owner_ok = owner.is_null() || ctx_owner == owner;
    let inst_ok = inst.is_null() || ctx_inst == inst;
    owner_ok && inst_ok
}

/// [`FsRtlInsertPerStreamContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertperstreamcontext).
///
/// # Safety
/// `header` is an initialized advanced FCB header; `ctx` is a caller-allocated
/// `FSRTL_PER_STREAM_CONTEXT`.
pub unsafe extern "C" fn FsRtlInsertPerStreamContext(
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
    ctx: *mut FSRTL_PER_STREAM_CONTEXT,
) -> NTSTATUS {
    // SAFETY: `header` is a live advanced FCB header per caller contract.
    if !unsafe { stream_supported(header) } || ctx.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    // SAFETY: per the contract.
    unsafe {
        lock_contexts(header);
        let head = &raw mut (*header).FilterContexts;
        let entry = &raw mut (*ctx).Links;
        let first = (*head).Flink;
        (*entry).Flink = first;
        (*entry).Blink = head;
        (*first).Blink = entry;
        (*head).Flink = entry;
        unlock_contexts(header);
    }
    STATUS_SUCCESS
}

/// [`FsRtlLookupPerStreamContextInternal`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookupperstreamcontext).
///
/// # Safety
/// `header` is an initialized advanced FCB header.
pub unsafe extern "C" fn FsRtlLookupPerStreamContextInternal(
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_STREAM_CONTEXT {
    // SAFETY: `header` is null or a live advanced FCB header per caller contract.
    if !unsafe { stream_supported(header) } {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        lock_contexts(header);
        let head = &raw mut (*header).FilterContexts;
        let mut cur = (*head).Flink;
        let mut found = core::ptr::null_mut();
        while !cur.is_null() && cur != head {
            let ctx = cur.cast::<FSRTL_PER_STREAM_CONTEXT>();
            if matches((*ctx).OwnerId, (*ctx).InstanceId, owner_id, instance_id) {
                found = ctx;
                break;
            }
            cur = (*cur).Flink;
        }
        unlock_contexts(header);
        found
    }
}

/// [`FsRtlRemovePerStreamContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveperstreamcontext).
///
/// # Safety
/// `header` is an initialized advanced FCB header.
pub unsafe extern "C" fn FsRtlRemovePerStreamContext(
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_STREAM_CONTEXT {
    // SAFETY: `header` is null or a live advanced FCB header per caller contract.
    if !unsafe { stream_supported(header) } {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        lock_contexts(header);
        let head = &raw mut (*header).FilterContexts;
        let mut cur = (*head).Flink;
        let mut removed = core::ptr::null_mut();
        while !cur.is_null() && cur != head {
            let ctx = cur.cast::<FSRTL_PER_STREAM_CONTEXT>();
            if matches((*ctx).OwnerId, (*ctx).InstanceId, owner_id, instance_id) {
                let prev = (*cur).Blink;
                let next = (*cur).Flink;
                (*prev).Flink = next;
                (*next).Blink = prev;
                (*cur).Flink = core::ptr::null_mut();
                (*cur).Blink = core::ptr::null_mut();
                removed = ctx;
                break;
            }
            cur = (*cur).Flink;
        }
        unlock_contexts(header);
        removed
    }
}

/// Intrusive `LIST_ENTRY` head wrapper protected by [`PerFileControl::state`].
#[repr(transparent)]
struct PerFileList(LIST_ENTRY);

// SAFETY: `PerFileList` is only accessed while holding `PerFileControl::state`.
unsafe impl Send for PerFileList {}
// SAFETY: shared readers (`FsRtlLookupPerFileContext`) only traverse links while
// holding `PerFileControl::state.read()`.
unsafe impl Sync for PerFileList {}

/// Internal per-file context list head hung on `FileContextSupportPointer`.
struct PerFileControl {
    state: PushLock<PerFileList>,
}

/// Lazily initialize the per-file context list head stored at `slot`.
///
/// # Safety
/// `slot` is a pointer-aligned `FileContextSupportPointer` slot.
unsafe fn get_or_init_per_file(slot: *mut *mut c_void) -> Option<*mut PerFileControl> {
    // SAFETY: `slot` is a pointer-aligned `FileContextSupportPointer`.
    let atomic = unsafe { AtomicPtr::from_ptr(slot) };
    let existing = atomic.load(Ordering::Acquire);
    if !existing.is_null() {
        return Some(existing.cast());
    }
    let fresh = pool::alloc_zeroed(size_of::<PerFileControl>(), TAG_PFCTX).cast::<PerFileControl>();
    if fresh.is_null() {
        return None;
    }
    // SAFETY: newly allocated `PerFileControl`, uniquely owned until published.
    unsafe {
        fresh.write(PerFileControl {
            state: PushLock::ranked(
                PassiveRank::FsRtlContext,
                PerFileList(LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                }),
            ),
        });
        let head = &raw mut (*fresh).state.get_mut().0;
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        });
    }
    match atomic.compare_exchange(
        core::ptr::null_mut(),
        fresh.cast(),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Some(fresh),
        Err(winner) => {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            let _ = unsafe { pool::free(fresh.cast()) };
            Some(winner.cast())
        }
    }
}

/// [`FsRtlInsertPerFileContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertperfilecontext).
///
/// # Safety
/// `per_file_ptr` points to the file system's `FileContextSupportPointer`
/// slot; `ctx` is a caller-allocated `FSRTL_PER_FILE_CONTEXT`.
pub unsafe extern "C" fn FsRtlInsertPerFileContext(
    per_file_ptr: *mut *mut c_void,
    ctx: *mut FSRTL_PER_FILE_CONTEXT,
) -> NTSTATUS {
    if per_file_ptr.is_null() || ctx.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    // SAFETY: per the contract.
    let Some(ctrl) = (unsafe { get_or_init_per_file(per_file_ptr) }) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `ctrl` is live; `ctx` is valid per contract.
    unsafe {
        let mut guard = (*ctrl).state.lock();
        let head = &raw mut guard.0;
        let entry = &raw mut (*ctx).Links;
        let first = (*head).Flink;
        (*entry).Flink = first;
        (*entry).Blink = head;
        (*first).Blink = entry;
        (*head).Flink = entry;
    }
    STATUS_SUCCESS
}

/// [`FsRtlLookupPerFileContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookupperfilecontext).
///
/// # Safety
/// `per_file_ptr` is null or points to a `FileContextSupportPointer` slot.
pub unsafe extern "C" fn FsRtlLookupPerFileContext(
    per_file_ptr: *mut *mut c_void,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_FILE_CONTEXT {
    if per_file_ptr.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let ctrl = unsafe { AtomicPtr::from_ptr(per_file_ptr).load(Ordering::Acquire) }
        .cast::<PerFileControl>();
    if ctrl.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `ctrl` is initialized and guarded by its ranked push lock.
    unsafe {
        let guard = (*ctrl).state.read();
        let head = core::ptr::from_ref(&guard.0).cast_mut();
        let mut cur = (*head).Flink;
        let mut found = core::ptr::null_mut();
        while !cur.is_null() && cur != head {
            let ctx = cur.cast::<FSRTL_PER_FILE_CONTEXT>();
            if matches((*ctx).OwnerId, (*ctx).InstanceId, owner_id, instance_id) {
                found = ctx;
                break;
            }
            cur = (*cur).Flink;
        }
        found
    }
}

/// [`FsRtlRemovePerFileContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveperfilecontext).
///
/// # Safety
/// `per_file_ptr` is null or points to a `FileContextSupportPointer` slot.
pub unsafe extern "C" fn FsRtlRemovePerFileContext(
    per_file_ptr: *mut *mut c_void,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_FILE_CONTEXT {
    if per_file_ptr.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let ctrl = unsafe { AtomicPtr::from_ptr(per_file_ptr).load(Ordering::Acquire) }
        .cast::<PerFileControl>();
    if ctrl.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `ctrl` is initialized and guarded by its ranked push lock.
    unsafe {
        let mut guard = (*ctrl).state.lock();
        let head = &raw mut guard.0;
        let mut cur = (*head).Flink;
        let mut removed = core::ptr::null_mut();
        while !cur.is_null() && cur != head {
            let ctx = cur.cast::<FSRTL_PER_FILE_CONTEXT>();
            if matches((*ctx).OwnerId, (*ctx).InstanceId, owner_id, instance_id) {
                let prev = (*cur).Blink;
                let next = (*cur).Flink;
                (*prev).Flink = next;
                (*next).Blink = prev;
                (*cur).Flink = core::ptr::null_mut();
                (*cur).Blink = core::ptr::null_mut();
                removed = ctx;
                break;
            }
            cur = (*cur).Flink;
        }
        removed
    }
}

/// [`FsRtlTeardownPerFileContexts`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlteardownperfilecontexts):
/// atomically detach `*per_file_ptr`, invoke `FreeCallback` on every attached
/// `FSRTL_PER_FILE_CONTEXT`, and free the `PerFileControl` block.
///
/// # Safety
/// `per_file_ptr` points to a file system's `FileContextSupportPointer` slot.
pub unsafe extern "C" fn FsRtlTeardownPerFileContexts(per_file_ptr: *mut *mut c_void) {
    if per_file_ptr.is_null() {
        return;
    }
    // SAFETY: per caller contract; exclusive teardown swap matching `ntoskrnl.exe`.
    let raw =
        unsafe { AtomicPtr::from_ptr(per_file_ptr).swap(core::ptr::null_mut(), Ordering::AcqRel) };
    if raw.is_null() {
        return;
    }
    let ctrl = raw.cast::<PerFileControl>();
    let mut to_free = Vec::new();
    // SAFETY: `ctrl` was detached exclusively from `per_file_ptr`.
    unsafe {
        {
            let mut guard = (*ctrl).state.lock();
            let head = &raw mut guard.0;
            let mut cur = (*head).Flink;
            while !cur.is_null() && cur != head {
                let next = (*cur).Flink;
                let ctx = cur.cast::<FSRTL_PER_FILE_CONTEXT>();
                (*cur).Flink = cur;
                (*cur).Blink = cur;
                to_free.push((ctx, (*ctx).FreeCallback));
                cur = next;
            }
            (*head).Flink = head;
            (*head).Blink = head;
        }
        let _ = pool::free(ctrl.cast());
    }
    seh::drop_on_unwind(to_free.into_iter(), |iter| {
        for (ctx, cb) in iter {
            if let Some(free_fn) = cb {
                // SAFETY: driver-supplied `FreeCallback` invoked outside lock through SEH (`FSCC-4`).
                unsafe {
                    seh::call(
                        free_fn as *const () as usize,
                        [ctx.addr(), 0, 0, 0],
                        &Guard::Nothing,
                    );
                }
            }
        }
    });
}

/// [`FsRtlInsertPerFileObjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertperfileobjectcontext).
///
/// Stored directly in `FILE_OBJECT`'s `own_front` [`NkFileExt`] (ARCH-1, OB-3)
/// so contexts remain accessible through `IRP_MJ_CLOSE` and die with the file
/// object block.
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `ctx` is a caller-allocated
/// `FSRTL_PER_FILEOBJECT_CONTEXT`.
pub unsafe extern "C" fn FsRtlInsertPerFileObjectContext(
    file_object: *mut FILE_OBJECT,
    ctx: *mut FSRTL_PER_FILEOBJECT_CONTEXT,
) -> NTSTATUS {
    if file_object.is_null() || ctx.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `file_object` is a live `FILE_OBJECT` per caller contract.
    let Some(ext) = (unsafe { crate::io::file::ext_raw(file_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut list = ext.contexts.lock();
    let addr = ctx.addr();
    // Deduplicate identical context pointers (ARCH-1).
    if list.contains(&addr) {
        return STATUS_INVALID_PARAMETER;
    }
    if list.try_reserve(1).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    list.push(addr);
    STATUS_SUCCESS
}

/// [`FsRtlLookupPerFileObjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookupperfileobjectcontext).
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
pub unsafe extern "C" fn FsRtlLookupPerFileObjectContext(
    file_object: *mut FILE_OBJECT,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_FILEOBJECT_CONTEXT {
    // SAFETY: `file_object` is null or a live `FILE_OBJECT` per caller contract.
    let Some(ext) = (unsafe { crate::io::file::ext_raw(file_object) }) else {
        return core::ptr::null_mut();
    };
    let list = ext.contexts.lock();
    for &ctx_addr in list.iter() {
        let ctx = core::ptr::with_exposed_provenance_mut::<FSRTL_PER_FILEOBJECT_CONTEXT>(ctx_addr);
        // SAFETY: inserted contexts stay valid until removed.
        if unsafe { matches((*ctx).OwnerId, (*ctx).InstanceId, owner_id, instance_id) } {
            return ctx;
        }
    }
    core::ptr::null_mut()
}

/// [`FsRtlRemovePerFileObjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveperfileobjectcontext).
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
pub unsafe extern "C" fn FsRtlRemovePerFileObjectContext(
    file_object: *mut FILE_OBJECT,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_FILEOBJECT_CONTEXT {
    // SAFETY: `file_object` is null or a live `FILE_OBJECT` per caller contract.
    let Some(ext) = (unsafe { crate::io::file::ext_raw(file_object) }) else {
        return core::ptr::null_mut();
    };
    let mut list = ext.contexts.lock();
    for i in 0..list.len() {
        let ctx = core::ptr::with_exposed_provenance_mut::<FSRTL_PER_FILEOBJECT_CONTEXT>(list[i]);
        // SAFETY: inserted contexts stay valid until removed.
        if unsafe { matches((*ctx).OwnerId, (*ctx).InstanceId, owner_id, instance_id) } {
            list.swap_remove(i);
            return ctx;
        }
    }
    core::ptr::null_mut()
}
