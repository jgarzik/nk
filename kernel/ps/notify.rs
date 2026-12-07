//! Process, thread, and image-load notify routines: drivers register callbacks
//! in Windows' 64-entry tables and NK dispatches them at `PASSIVE_LEVEL` on
//! user process creation/exit, thread creation/exit, and image mapping.

#![allow(non_snake_case)]

use crate::ex::rundown;
use crate::ke::seh::{self, Guard};
use crate::ke::spinlock::{Rank, SpinLock};
use alloc::sync::Arc;
use core::ffi::c_void;
use nk_ntabi::ex::EX_RUNDOWN_REF;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_ntabi::user::{IMAGE_INFO, PS_CREATE_NOTIFY_INFO};

/// How many routines may be registered per table: Windows' table size.
const SLOTS: usize = 64;

/// Process-notify registration flags.
const REMOVE: u32 = 1;
const EX: u32 = 2;
const SUBSYSTEMS: u32 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Entry {
    routine: usize,
    flags: u32,
}

/// One registered notify routine protected by an `EX_RUNDOWN_REF` so
/// unregistration waits for every in-flight callback to finish before the
/// caller's driver can unload.
struct NotifySlot<T: Copy + PartialEq> {
    item: T,
    rundown: EX_RUNDOWN_REF,
}

impl<T: Copy + PartialEq> NotifySlot<T> {
    fn rundown_ptr(&self) -> *mut EX_RUNDOWN_REF {
        core::ptr::from_ref(&self.rundown).cast_mut()
    }

    fn new(item: T) -> Arc<Self> {
        let slot = Arc::new(Self {
            item,
            rundown: EX_RUNDOWN_REF::new(0),
        });
        // SAFETY: freshly initialized rundown reference.
        unsafe { rundown::ExInitializeRundownProtection(slot.rundown_ptr()) };
        slot
    }

    fn acquire(&self) -> bool {
        // SAFETY: `self.rundown` is initialized for the lifetime of `NotifySlot`.
        unsafe { rundown::ExAcquireRundownProtection(self.rundown_ptr()) != 0 }
    }

    fn release(&self) {
        // SAFETY: balances a successful `acquire()`.
        unsafe { rundown::ExReleaseRundownProtection(self.rundown_ptr()) };
    }

    fn wait_for_release(&self) {
        // SAFETY: `self.rundown` is initialized and detached from `TABLES`.
        unsafe { rundown::ExWaitForRundownProtectionRelease(self.rundown_ptr()) };
    }
}

/// SEH `Guard::Undo` cleanup that releases a notify slot's rundown reference
/// and drops its `Arc` if a driver callback unwinds via an exception.
///
/// # Safety
/// Cursor passed to SEH `Guard::Undo` so an exception unwinding past a notify
/// callback releases rundown on the active slot AND all remaining snapshotted
/// slots (`i..count`), preventing `PsRemove*NotifyRoutine` from hanging forever.
struct DispatchCursor<T: Copy + PartialEq> {
    snapshot: *mut [Option<Arc<NotifySlot<T>>>; SLOTS],
    index: usize,
    count: usize,
}

/// Release rundown on all remaining snapshotted slots if a notify callback
/// unwinds via SEH.
///
/// # Safety
/// `ctx` points to a live [`DispatchCursor<T>`] on the unwinding stack frame.
unsafe fn release_remaining_unwind<T: Copy + PartialEq>(ctx: *mut c_void) {
    // SAFETY: per the contract.
    let cursor = unsafe { &mut *ctx.cast::<DispatchCursor<T>>() };
    // SAFETY: `cursor.snapshot` points to the caller's live stack array.
    let snapshot = unsafe { &mut *cursor.snapshot };
    for slot_opt in snapshot[cursor.index..cursor.count].iter_mut() {
        if let Some(slot) = slot_opt.take() {
            slot.release();
            drop(slot);
        }
    }
}

struct NotifyTables {
    process: [Option<Arc<NotifySlot<Entry>>>; SLOTS],
    thread: [Option<Arc<NotifySlot<usize>>>; SLOTS],
    image: [Option<Arc<NotifySlot<usize>>>; SLOTS],
}

static TABLES: SpinLock<NotifyTables> = SpinLock::new(
    Rank::TableLeaf,
    NotifyTables {
        process: [const { None }; SLOTS],
        thread: [const { None }; SLOTS],
        image: [const { None }; SLOTS],
    },
);

/// `MmVerifyCallbackFunctionCheckFlags`: whether `routine` is code of a
/// loaded image, and, for an `Ex` registration, one linked with `/INTEGRITYCHECK`.
fn verify(routine: usize, flags: u32) -> bool {
    crate::ldr::with_module_view(routine as u64, |_module, image| {
        if flags & EX == 0 {
            return true;
        }
        nk_pe::image_headers(image)
            .is_ok_and(|h| h.dll_characteristics & nk_pe::DLLCHARACTERISTICS_FORCE_INTEGRITY != 0)
    })
    .unwrap_or(false)
}

fn set_process(routine: usize, flags: u32) -> NTSTATUS {
    if flags & REMOVE != 0 {
        let wanted = Entry {
            routine,
            flags: flags & !REMOVE,
        };
        let removed = {
            let mut tables = TABLES.lock();
            tables
                .process
                .iter_mut()
                .find(|slot| slot.as_ref().is_some_and(|s| s.item == wanted))
                .and_then(Option::take)
        };
        return match removed {
            Some(slot) => {
                slot.wait_for_release();
                drop(slot);
                STATUS_SUCCESS
            }
            None => STATUS_PROCEDURE_NOT_FOUND,
        };
    }
    if !verify(routine, flags) {
        return STATUS_ACCESS_DENIED;
    }
    let fresh = NotifySlot::new(Entry { routine, flags });
    let mut tables = TABLES.lock();
    match tables.process.iter_mut().find(|slot| slot.is_none()) {
        Some(slot) => {
            *slot = Some(fresh);
            STATUS_SUCCESS
        }
        None => {
            drop(tables);
            drop(fresh);
            STATUS_INVALID_PARAMETER
        }
    }
}

/// [`PsSetCreateProcessNotifyRoutine`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutine).
///
/// # Safety
/// `routine` is a valid `PCREATE_PROCESS_NOTIFY_ROUTINE` function pointer that
/// remains mapped until unregistered with `remove != 0`.
pub(crate) unsafe extern "C" fn PsSetCreateProcessNotifyRoutine(
    routine: *mut c_void,
    remove: u8,
) -> NTSTATUS {
    set_process(routine.addr(), if remove != 0 { REMOVE } else { 0 })
}

/// [`PsSetCreateProcessNotifyRoutineEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex).
///
/// # Safety
/// `routine` is a valid `PCREATE_PROCESS_NOTIFY_ROUTINE_EX` function pointer
/// that remains mapped until unregistered with `remove != 0`.
pub(crate) unsafe extern "C" fn PsSetCreateProcessNotifyRoutineEx(
    routine: *mut c_void,
    remove: u8,
) -> NTSTATUS {
    set_process(routine.addr(), EX | if remove != 0 { REMOVE } else { 0 })
}

const NOTIFY_SUBSYSTEMS: u32 = 0;

/// [`PsSetCreateProcessNotifyRoutineEx2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex2).
///
/// # Safety
/// `routine` is a valid `PCREATE_PROCESS_NOTIFY_ROUTINE_EX` function pointer
/// that remains mapped until unregistered with `remove != 0`.
pub(crate) unsafe extern "C" fn PsSetCreateProcessNotifyRoutineEx2(
    notify_type: u32,
    routine: *mut c_void,
    remove: u8,
) -> NTSTATUS {
    if notify_type != NOTIFY_SUBSYSTEMS {
        return STATUS_INVALID_PARAMETER;
    }
    let remove = if remove != 0 { REMOVE } else { 0 };
    set_process(routine.addr(), EX | SUBSYSTEMS | remove)
}

/// [`PsSetCreateThreadNotifyRoutine`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine).
///
/// # Safety
/// `routine` must be a valid `PCREATE_THREAD_NOTIFY_ROUTINE` function pointer
/// that remains mapped until removed via [`PsRemoveCreateThreadNotifyRoutine`].
pub(crate) unsafe extern "C" fn PsSetCreateThreadNotifyRoutine(routine: *mut c_void) -> NTSTATUS {
    let fresh = NotifySlot::new(routine.addr());
    let mut tables = TABLES.lock();
    match tables.thread.iter_mut().find(|slot| slot.is_none()) {
        Some(slot) => {
            *slot = Some(fresh);
            STATUS_SUCCESS
        }
        None => {
            drop(tables);
            drop(fresh);
            STATUS_INSUFFICIENT_RESOURCES
        }
    }
}

/// [`PsRemoveCreateThreadNotifyRoutine`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremovecreatethreadnotifyroutine).
pub(crate) extern "C" fn PsRemoveCreateThreadNotifyRoutine(routine: *mut c_void) -> NTSTATUS {
    let wanted = routine.addr();
    let removed = {
        let mut tables = TABLES.lock();
        tables
            .thread
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|s| s.item == wanted))
            .and_then(Option::take)
    };
    match removed {
        Some(slot) => {
            slot.wait_for_release();
            drop(slot);
            STATUS_SUCCESS
        }
        None => STATUS_PROCEDURE_NOT_FOUND,
    }
}

// ATOMIC(stat): count of registered image-load notification callbacks
static IMAGE_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Fast lock-free check for whether any `PsSetLoadImageNotifyRoutine` callback
/// is currently registered.
#[inline]
pub(crate) fn has_image_callbacks() -> bool {
    IMAGE_COUNT.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// [`PsSetLoadImageNotifyRoutine`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine).
///
/// # Safety
/// `routine` must be a valid `PLOAD_IMAGE_NOTIFY_ROUTINE` function pointer
/// that remains mapped until removed via [`PsRemoveLoadImageNotifyRoutine`].
pub(crate) unsafe extern "C" fn PsSetLoadImageNotifyRoutine(routine: *mut c_void) -> NTSTATUS {
    let fresh = NotifySlot::new(routine.addr());
    let mut tables = TABLES.lock();
    match tables.image.iter_mut().find(|slot| slot.is_none()) {
        Some(slot) => {
            *slot = Some(fresh);
            IMAGE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
            STATUS_SUCCESS
        }
        None => {
            drop(tables);
            drop(fresh);
            STATUS_INSUFFICIENT_RESOURCES
        }
    }
}

/// [`PsRemoveLoadImageNotifyRoutine`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremoveloadimagenotifyroutine).
pub(crate) extern "C" fn PsRemoveLoadImageNotifyRoutine(routine: *mut c_void) -> NTSTATUS {
    let wanted = routine.addr();
    let removed = {
        let mut tables = TABLES.lock();
        let found = tables
            .image
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|s| s.item == wanted))
            .and_then(Option::take);
        if found.is_some() {
            IMAGE_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
        }
        found
    };
    match removed {
        Some(slot) => {
            slot.wait_for_release();
            drop(slot);
            STATUS_SUCCESS
        }
        None => STATUS_PROCEDURE_NOT_FOUND,
    }
}

/// Snapshot all currently active slots in `table`, acquiring rundown protection
/// on each slot while `TABLES` is held.
fn snapshot_acquired<T: Copy + PartialEq>(
    table: &[Option<Arc<NotifySlot<T>>>; SLOTS],
) -> ([Option<Arc<NotifySlot<T>>>; SLOTS], usize) {
    let mut out: [Option<Arc<NotifySlot<T>>>; SLOTS] = [const { None }; SLOTS];
    let mut n = 0usize;
    for slot in table.iter().flatten() {
        if slot.acquire() {
            out[n] = Some(Arc::clone(slot));
            n += 1;
        }
    }
    (out, n)
}

/// Dispatch registered process-creation or process-exit notify routines at `PASSIVE_LEVEL`.
///
/// For creation (`create_info.is_some()`), an `Ex` callback may fail creation by
/// setting `CreationStatus` to an error NTSTATUS; that status is returned.
///
/// # Safety
/// `create_info` (if `Some`) and its embedded `UNICODE_STRING` pointers are valid
/// for the call.
#[allow(dead_code)]
pub(crate) unsafe fn dispatch_process(
    process: &super::process::Process,
    parent_pid: u64,
    pid: u64,
    create_info: Option<&mut PS_CREATE_NOTIFY_INFO>,
) -> NTSTATUS {
    let (mut snapshot, count) = {
        let tables = TABLES.lock();
        snapshot_acquired(&tables.process)
    };
    let creating = create_info.is_some();
    let info_ptr = match create_info {
        Some(info) => core::ptr::from_mut(info),
        None => core::ptr::null_mut(),
    };
    let mut result = STATUS_SUCCESS;
    for i in 0..count {
        if !nt_success(result) {
            if let Some(slot) = snapshot[i].take() {
                slot.release();
                drop(slot);
            }
            continue;
        }
        let Some(entry) = snapshot[i].as_ref().map(|s| s.item) else {
            continue;
        };
        let mut cursor = DispatchCursor {
            snapshot: &raw mut snapshot,
            index: i,
            count,
        };
        let guard = Guard::Undo {
            undo: release_remaining_unwind::<Entry>,
            context: (&raw mut cursor).cast(),
        };
        if entry.flags & EX != 0 {
            // SAFETY: registered via `PsSetCreateProcessNotifyRoutineEx*`;
            // rundown keeps the driver image alive through the call.
            unsafe {
                seh::call(
                    entry.routine,
                    [process.addr(), pid as usize, info_ptr.addr(), 0],
                    &guard,
                );
            }
            if let Some(slot) = snapshot[i].take() {
                slot.release();
                drop(slot);
            }
            if !info_ptr.is_null() {
                // SAFETY: `info_ptr` came from a valid `&mut PS_CREATE_NOTIFY_INFO`.
                let st = unsafe { (*info_ptr).CreationStatus };
                if !nt_success(st) {
                    result = st;
                }
            }
        } else {
            // SAFETY: registered via `PsSetCreateProcessNotifyRoutine`;
            // rundown keeps the driver image alive through the call.
            unsafe {
                seh::call(
                    entry.routine,
                    [parent_pid as usize, pid as usize, usize::from(creating), 0],
                    &guard,
                );
            }
            if let Some(slot) = snapshot[i].take() {
                slot.release();
                drop(slot);
            }
        }
    }
    result
}

/// Dispatch registered thread-creation or thread-exit notify routines at `PASSIVE_LEVEL`.
#[allow(dead_code)]
pub(crate) fn dispatch_thread(pid: u64, tid: u64, create: bool) {
    let (mut snapshot, count) = {
        let tables = TABLES.lock();
        snapshot_acquired(&tables.thread)
    };
    for i in 0..count {
        let Some(routine) = snapshot[i].as_ref().map(|s| s.item) else {
            continue;
        };
        let mut cursor = DispatchCursor {
            snapshot: &raw mut snapshot,
            index: i,
            count,
        };
        let guard = Guard::Undo {
            undo: release_remaining_unwind::<usize>,
            context: (&raw mut cursor).cast(),
        };
        // SAFETY: registered via `PsSetCreateThreadNotifyRoutine`; rundown
        // keeps the driver image alive through the call.
        unsafe {
            seh::call(
                routine,
                [pid as usize, tid as usize, usize::from(create), 0],
                &guard,
            );
        }
        if let Some(slot) = snapshot[i].take() {
            slot.release();
            drop(slot);
        }
    }
}

/// Check whether any registered process, thread, or image-load notify routine
/// points into `[base, end)`. Returns the count of surviving pointers.
pub(crate) fn check_range_unused(base: u64, end: u64) -> usize {
    let in_range = |addr: usize| {
        let a = addr as u64;
        a >= base && a < end
    };
    let tables = TABLES.lock();
    let mut hits = 0usize;
    for slot in tables.process.iter().flatten() {
        if in_range(slot.item.routine) {
            hits += 1;
        }
    }
    for slot in tables.thread.iter().flatten() {
        if in_range(slot.item) {
            hits += 1;
        }
    }
    for slot in tables.image.iter().flatten() {
        if in_range(slot.item) {
            hits += 1;
        }
    }
    hits
}

/// Parameters for [`notify_image_load`].
pub(crate) struct ImageLoadInfo<'a> {
    pub name_utf16: &'a [u16],
    pub pid: u64,
    pub base: u64,
    pub size: usize,
    pub system_mode: bool,
}

/// Safe convenience wrapper to dispatch registered load-image callbacks at
/// `PASSIVE_LEVEL` when an image is loaded (driver or `SEC_IMAGE` view).
pub(crate) fn notify_image_load(load: ImageLoadInfo<'_>) {
    if !has_image_callbacks() {
        return;
    }
    let us = nk_rtl::counted::unicode_string_clamped(load.name_utf16);
    let byte_len = us.Length;
    // `IMAGE_INFO.Properties`: bits 0..8 = `ImageAddressingMode`
    // (`IMAGE_ADDRESSING_MODE_32BIT = 3` on Windows 64-bit), bit 8 (`0x100`) = `SystemModeImage`.
    const IMAGE_ADDRESSING_MODE_32BIT: usize = 3;
    let info = IMAGE_INFO {
        Properties: IMAGE_ADDRESSING_MODE_32BIT | if load.system_mode { 1 << 8 } else { 0 },
        ImageBase: core::ptr::with_exposed_provenance_mut(load.base as usize),
        ImageSelector: 0,
        ImageSize: load.size,
        ImageSectionNumber: 0,
    };
    let name_ptr = if byte_len == 0 {
        core::ptr::null()
    } else {
        &raw const us
    };
    // SAFETY: `us` and `info` live on this stack frame for the duration of the call.
    unsafe { dispatch_image(name_ptr, load.pid, &raw const info) };
}

/// Dispatch registered load-image notify routines at `PASSIVE_LEVEL`.
///
/// # Safety
/// `full_image_name` (if non-null) and `image_info` are valid for the call.
pub(crate) unsafe fn dispatch_image(
    full_image_name: *const UNICODE_STRING,
    pid: u64,
    image_info: *const IMAGE_INFO,
) {
    let (mut snapshot, count) = {
        let tables = TABLES.lock();
        snapshot_acquired(&tables.image)
    };
    for i in 0..count {
        let Some(routine) = snapshot[i].as_ref().map(|s| s.item) else {
            continue;
        };
        let mut cursor = DispatchCursor {
            snapshot: &raw mut snapshot,
            index: i,
            count,
        };
        let guard = Guard::Undo {
            undo: release_remaining_unwind::<usize>,
            context: (&raw mut cursor).cast(),
        };
        // SAFETY: registered via `PsSetLoadImageNotifyRoutine`; rundown keeps
        // the driver image alive through the call.
        unsafe {
            seh::call(
                routine,
                [full_image_name.addr(), pid as usize, image_info.addr(), 0],
                &guard,
            );
        }
        if let Some(slot) = snapshot[i].take() {
            slot.release();
            drop(slot);
        }
    }
}
