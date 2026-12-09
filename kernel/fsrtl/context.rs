//! Per-stream, per-file, and per-file-object filter contexts and the Filter
//! Manager call table (`FsRtl*Per*Context*`, `FsRtlRegisterFltMgrCalls`).

#![allow(non_snake_case)]

use super::{ContextLockGuard, free_pool};
use crate::executive::pushlock::{PassiveRank, PushLock};
use crate::kcore::seh::{self, DriverCall, Guard};
use crate::memory::pool;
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

/// `FsRtlRegisterFltMgrCalls`: accept `fltmgr.sys`'s kernel callback table.
pub(crate) extern "C" fn FsRtlRegisterFltMgrCalls(_calls: *const c_void) {}

/// True when `header` is an advanced FCB header that supports filter contexts.
///
/// # Safety
/// `header` is null or a live `FSRTL_ADVANCED_FCB_HEADER`.
unsafe fn stream_supported(header: *mut FSRTL_ADVANCED_FCB_HEADER) -> bool {
    if header.is_null() {
        return false;
    }
    // SAFETY: `header` is a non-null live `FSRTL_ADVANCED_FCB_HEADER`.
    let flags = unsafe { (*header).Common.Flags };
    // SAFETY: `header` is a non-null live `FSRTL_ADVANCED_FCB_HEADER`.
    let flags2 = unsafe { (*header).Common.Flags2 };
    flags & FSRTL_FLAG_ADVANCED_HEADER != 0 && flags2 & FSRTL_FLAG2_SUPPORTS_FILTER_CONTEXTS != 0
}

fn matches(ctx_owner: usize, ctx_inst: usize, owner: usize, inst: usize) -> bool {
    let owner_ok = owner == 0 || ctx_owner == owner;
    let inst_ok = inst == 0 || ctx_inst == inst;
    owner_ok && inst_ok
}

/// [`FsRtlInsertPerStreamContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertperstreamcontext).
///
/// # Safety
/// `header` is an initialized advanced FCB header; `ctx` is a caller-allocated
/// `FSRTL_PER_STREAM_CONTEXT`.
pub(crate) unsafe extern "C" fn FsRtlInsertPerStreamContext(
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
    ctx: *mut FSRTL_PER_STREAM_CONTEXT,
) -> NTSTATUS {
    // SAFETY: `header` is a live advanced FCB header per caller contract.
    if !unsafe { stream_supported(header) } || ctx.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    // SAFETY: `header` is a valid advanced FCB header supporting filter contexts.
    let _lock = unsafe { ContextLockGuard::acquire(header) };
    let head = header
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            FSRTL_ADVANCED_FCB_HEADER,
            FilterContexts
        ))
        .cast::<LIST_ENTRY>();
    let entry = ctx
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(FSRTL_PER_STREAM_CONTEXT, Links))
        .cast::<LIST_ENTRY>();
    // SAFETY: `_lock` exclusively protects `header.FilterContexts`.
    let first = unsafe { (*head).Flink };
    // SAFETY: `entry` points to `ctx.Links` in a caller-allocated `FSRTL_PER_STREAM_CONTEXT`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: first,
            Blink: head,
        })
    };
    // SAFETY: `first` is the head node (or sentinel) of `header.FilterContexts` under `_lock`.
    unsafe { (*first).Blink = entry };
    // SAFETY: `_lock` exclusively protects `header.FilterContexts`.
    unsafe { (*head).Flink = entry };
    STATUS_SUCCESS
}

/// [`FsRtlLookupPerStreamContextInternal`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookupperstreamcontext).
///
/// # Safety
/// `header` is an initialized advanced FCB header.
pub(crate) unsafe extern "C" fn FsRtlLookupPerStreamContextInternal(
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_STREAM_CONTEXT {
    // SAFETY: `header` is null or a live advanced FCB header per caller contract.
    if !unsafe { stream_supported(header) } {
        return core::ptr::null_mut();
    }
    // SAFETY: `header` is a valid advanced FCB header supporting filter contexts.
    let _lock = unsafe { ContextLockGuard::acquire(header) };
    let head = header
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            FSRTL_ADVANCED_FCB_HEADER,
            FilterContexts
        ))
        .cast::<LIST_ENTRY>();
    // SAFETY: `_lock` protects `header.FilterContexts`.
    let mut cur = unsafe { (*head).Flink };
    let mut found = core::ptr::null_mut();
    while !cur.is_null() && cur != head {
        let ctx = cur.cast::<FSRTL_PER_STREAM_CONTEXT>();
        // SAFETY: `ctx` is a live `FSRTL_PER_STREAM_CONTEXT` linked into `header.FilterContexts`.
        let ctx_owner = unsafe { (*ctx).OwnerId };
        // SAFETY: `ctx` is a live `FSRTL_PER_STREAM_CONTEXT` linked into `header.FilterContexts`.
        let ctx_inst = unsafe { (*ctx).InstanceId };
        if matches(
            ctx_owner.addr(),
            ctx_inst.addr(),
            owner_id.addr(),
            instance_id.addr(),
        ) {
            found = ctx;
            break;
        }
        // SAFETY: `cur` is a live node in `header.FilterContexts` under `_lock`.
        cur = unsafe { (*cur).Flink };
    }
    found
}

/// [`FsRtlRemovePerStreamContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveperstreamcontext).
///
/// # Safety
/// `header` is an initialized advanced FCB header.
pub(crate) unsafe extern "C" fn FsRtlRemovePerStreamContext(
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
    owner_id: *mut c_void,
    instance_id: *mut c_void,
) -> *mut FSRTL_PER_STREAM_CONTEXT {
    // SAFETY: `header` is null or a live advanced FCB header per caller contract.
    if !unsafe { stream_supported(header) } {
        return core::ptr::null_mut();
    }
    // SAFETY: `header` is a valid advanced FCB header supporting filter contexts.
    let _lock = unsafe { ContextLockGuard::acquire(header) };
    let head = header
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            FSRTL_ADVANCED_FCB_HEADER,
            FilterContexts
        ))
        .cast::<LIST_ENTRY>();
    // SAFETY: `_lock` exclusively protects `header.FilterContexts`.
    let mut cur = unsafe { (*head).Flink };
    let mut removed = core::ptr::null_mut();
    while !cur.is_null() && cur != head {
        let ctx = cur.cast::<FSRTL_PER_STREAM_CONTEXT>();
        // SAFETY: `ctx` is a live `FSRTL_PER_STREAM_CONTEXT` linked under `_lock`.
        let ctx_owner = unsafe { (*ctx).OwnerId };
        // SAFETY: `ctx` is a live `FSRTL_PER_STREAM_CONTEXT` linked under `_lock`.
        let ctx_inst = unsafe { (*ctx).InstanceId };
        if matches(
            ctx_owner.addr(),
            ctx_inst.addr(),
            owner_id.addr(),
            instance_id.addr(),
        ) {
            // SAFETY: `cur` is a live node in `header.FilterContexts` under `_lock`.
            let prev = unsafe { (*cur).Blink };
            // SAFETY: `cur` is a live node in `header.FilterContexts` under `_lock`.
            let next = unsafe { (*cur).Flink };
            // SAFETY: `prev` is the predecessor node (or sentinel) under `_lock`.
            unsafe { (*prev).Flink = next };
            // SAFETY: `next` is the successor node (or sentinel) under `_lock`.
            unsafe { (*next).Blink = prev };
            // SAFETY: `cur` is now unlinked from `header.FilterContexts`.
            unsafe {
                cur.write(LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                })
            };
            removed = ctx;
            break;
        }
        // SAFETY: `cur` is a live node in `header.FilterContexts` under `_lock`.
        cur = unsafe { (*cur).Flink };
    }
    removed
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
    let fresh = pool::PoolBlock::try_alloc_zeroed(size_of::<PerFileControl>(), TAG_PFCTX)
        .ok()?
        .into_raw()
        .cast::<PerFileControl>();
    // SAFETY: `fresh` is a newly allocated, aligned `PerFileControl`, uniquely owned until published.
    unsafe {
        fresh.write(PerFileControl {
            state: PushLock::ranked(
                PassiveRank::FsRtlContext,
                PerFileList(LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                }),
            ),
        })
    };
    // SAFETY: `fresh` was just initialized and is uniquely owned before atomic publication.
    let state = unsafe { &mut (*fresh).state };
    let head = core::ptr::from_mut(&mut state.get_mut().0);
    // SAFETY: `head` points to the uniquely owned `LIST_ENTRY` inside `fresh`.
    unsafe {
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        })
    };
    match atomic.compare_exchange(
        core::ptr::null_mut(),
        fresh.cast(),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Some(fresh),
        Err(winner) => {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { free_pool(fresh.cast()) };
            Some(winner.cast())
        }
    }
}

/// [`FsRtlInsertPerFileContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertperfilecontext).
///
/// # Safety
/// `per_file_ptr` points to the file system's `FileContextSupportPointer`
/// slot; `ctx` is a caller-allocated `FSRTL_PER_FILE_CONTEXT`.
pub(crate) unsafe extern "C" fn FsRtlInsertPerFileContext(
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
    // SAFETY: `ctrl` is a live `PerFileControl` obtained from `get_or_init_per_file`.
    let mut guard = unsafe { &(*ctrl).state }.lock();
    let head = core::ptr::from_mut(&mut guard.0);
    let entry = ctx
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(FSRTL_PER_FILE_CONTEXT, Links))
        .cast::<LIST_ENTRY>();
    let first = guard.0.Flink;
    // SAFETY: `entry` points to `ctx.Links` in a caller-allocated `FSRTL_PER_FILE_CONTEXT`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: first,
            Blink: head,
        })
    };
    // SAFETY: `first` is the head node (or sentinel) of `ctrl`'s list under `guard`.
    unsafe { (*first).Blink = entry };
    guard.0.Flink = entry;
    STATUS_SUCCESS
}

/// [`FsRtlLookupPerFileContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookupperfilecontext).
///
/// # Safety
/// `per_file_ptr` is null or points to a `FileContextSupportPointer` slot.
pub(crate) unsafe extern "C" fn FsRtlLookupPerFileContext(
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
    // SAFETY: `ctrl` is a live `PerFileControl` guarded by its ranked push lock.
    let guard = unsafe { &(*ctrl).state }.read();
    let head = core::ptr::from_ref(&guard.0).cast_mut();
    let mut cur = guard.0.Flink;
    let mut found = core::ptr::null_mut();
    while !cur.is_null() && cur != head {
        let ctx = cur.cast::<FSRTL_PER_FILE_CONTEXT>();
        // SAFETY: `ctx` is a live `FSRTL_PER_FILE_CONTEXT` linked under `guard`.
        let ctx_owner = unsafe { (*ctx).OwnerId };
        // SAFETY: `ctx` is a live `FSRTL_PER_FILE_CONTEXT` linked under `guard`.
        let ctx_inst = unsafe { (*ctx).InstanceId };
        if matches(
            ctx_owner.addr(),
            ctx_inst.addr(),
            owner_id.addr(),
            instance_id.addr(),
        ) {
            found = ctx;
            break;
        }
        // SAFETY: `cur` is a live node in `ctrl`'s list under `guard`.
        cur = unsafe { (*cur).Flink };
    }
    found
}

/// [`FsRtlRemovePerFileContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveperfilecontext).
///
/// # Safety
/// `per_file_ptr` is null or points to a `FileContextSupportPointer` slot.
pub(crate) unsafe extern "C" fn FsRtlRemovePerFileContext(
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
    // SAFETY: `ctrl` is a live `PerFileControl` guarded by its ranked push lock.
    let mut guard = unsafe { &(*ctrl).state }.lock();
    let head = core::ptr::from_mut(&mut guard.0);
    let mut cur = guard.0.Flink;
    let mut removed = core::ptr::null_mut();
    while !cur.is_null() && cur != head {
        let ctx = cur.cast::<FSRTL_PER_FILE_CONTEXT>();
        // SAFETY: `ctx` is a live `FSRTL_PER_FILE_CONTEXT` linked under `guard`.
        let ctx_owner = unsafe { (*ctx).OwnerId };
        // SAFETY: `ctx` is a live `FSRTL_PER_FILE_CONTEXT` linked under `guard`.
        let ctx_inst = unsafe { (*ctx).InstanceId };
        if matches(
            ctx_owner.addr(),
            ctx_inst.addr(),
            owner_id.addr(),
            instance_id.addr(),
        ) {
            // SAFETY: `cur` is a live node in `ctrl`'s list under `guard`.
            let prev = unsafe { (*cur).Blink };
            // SAFETY: `cur` is a live node in `ctrl`'s list under `guard`.
            let next = unsafe { (*cur).Flink };
            // SAFETY: `prev` is the predecessor node (or sentinel) under `guard`.
            unsafe { (*prev).Flink = next };
            // SAFETY: `next` is the successor node (or sentinel) under `guard`.
            unsafe { (*next).Blink = prev };
            // SAFETY: `cur` is now unlinked from `ctrl`'s list.
            unsafe {
                cur.write(LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                })
            };
            removed = ctx;
            break;
        }
        // SAFETY: `cur` is a live node in `ctrl`'s list under `guard`.
        cur = unsafe { (*cur).Flink };
    }
    removed
}

/// [`FsRtlTeardownPerFileContexts`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlteardownperfilecontexts):
/// atomically detach `*per_file_ptr`, invoke `FreeCallback` on every attached
/// `FSRTL_PER_FILE_CONTEXT`, and free the `PerFileControl` block.
///
/// # Safety
/// `per_file_ptr` points to a file system's `FileContextSupportPointer` slot.
pub(crate) unsafe extern "C" fn FsRtlTeardownPerFileContexts(per_file_ptr: *mut *mut c_void) {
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
    {
        // SAFETY: `ctrl` was detached exclusively from `per_file_ptr`.
        let mut guard = unsafe { &(*ctrl).state }.lock();
        let head = core::ptr::from_mut(&mut guard.0);
        let mut cur = guard.0.Flink;
        while !cur.is_null() && cur != head {
            // SAFETY: `cur` is a live node in `ctrl`'s list under `guard`.
            let next = unsafe { (*cur).Flink };
            let ctx = cur.cast::<FSRTL_PER_FILE_CONTEXT>();
            // SAFETY: `cur` is being unlinked during teardown; self-link its `LIST_ENTRY`.
            unsafe {
                cur.write(LIST_ENTRY {
                    Flink: cur,
                    Blink: cur,
                })
            };
            // SAFETY: `ctx` is a live `FSRTL_PER_FILE_CONTEXT` being torn down.
            let cb = unsafe { (*ctx).FreeCallback };
            to_free.push((ctx, cb));
            cur = next;
        }
        guard.0.Flink = head;
        guard.0.Blink = head;
    }
    // SAFETY: `ctrl` was allocated by `pool::alloc_zeroed`, detached exclusively, and unlocked.
    unsafe { free_pool(ctrl.cast()) };
    seh::for_each_drop_on_unwind(to_free.into_iter(), |(ctx, cb)| {
        // SAFETY: driver-supplied `FreeCallback` invoked outside lock through SEH.
        let _ = unsafe { cb.call((ctx.cast(),), &Guard::Nothing) };
    });
}

/// [`FsRtlInsertPerFileObjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertperfileobjectcontext).
///
/// Stored directly in `FILE_OBJECT`'s `own_front` [`NkFileExt`]
/// so contexts remain accessible through `IRP_MJ_CLOSE` and die with the file
/// object block.
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `ctx` is a caller-allocated
/// `FSRTL_PER_FILEOBJECT_CONTEXT`.
pub(crate) unsafe extern "C" fn FsRtlInsertPerFileObjectContext(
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
    // Deduplicate identical context pointers.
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
pub(crate) unsafe extern "C" fn FsRtlLookupPerFileObjectContext(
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
        // SAFETY: inserted contexts stay valid until removed from `ext.contexts`.
        let ctx_owner = unsafe { (*ctx).OwnerId };
        // SAFETY: inserted contexts stay valid until removed from `ext.contexts`.
        let ctx_inst = unsafe { (*ctx).InstanceId };
        if matches(
            ctx_owner.addr(),
            ctx_inst.addr(),
            owner_id.addr(),
            instance_id.addr(),
        ) {
            return ctx;
        }
    }
    core::ptr::null_mut()
}

/// [`FsRtlRemovePerFileObjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveperfileobjectcontext).
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn FsRtlRemovePerFileObjectContext(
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
        // SAFETY: inserted contexts stay valid until removed from `ext.contexts`.
        let ctx_owner = unsafe { (*ctx).OwnerId };
        // SAFETY: inserted contexts stay valid until removed from `ext.contexts`.
        let ctx_inst = unsafe { (*ctx).InstanceId };
        if matches(
            ctx_owner.addr(),
            ctx_inst.addr(),
            owner_id.addr(),
            instance_id.addr(),
        ) {
            list.swap_remove(i);
            return ctx;
        }
    }
    core::ptr::null_mut()
}
