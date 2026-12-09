//! Process, thread, and image-load notify routines: drivers register callbacks
//! in Windows' 64-entry tables and NK dispatches them at `PASSIVE_LEVEL` on
//! user process creation/exit, thread creation/exit, and image mapping.

#![allow(non_snake_case)]

use crate::executive::rundown;
use crate::kcore::seh::{self, Guard};
use crate::kcore::spinlock::{Rank, SpinLock};
use alloc::sync::Arc;
use core::ffi::c_void;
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
    rundown: rundown::Rundown,
}

impl<T: Copy + PartialEq> NotifySlot<T> {
    fn new(item: T) -> Arc<Self> {
        Arc::new(Self {
            item,
            rundown: rundown::Rundown::new(),
        })
    }

    fn wait_for_release(&self) {
        self.rundown.drain_exclusive();
    }
}

/// RAII owner for a snapshot of rundown-acquired notify slots. Each slot is
/// held by an [`rundown::OwnedRundownGuard`], so dropping this snapshot (on
/// normal return or via [`seh::drop_on_unwind`]) tracks live guards in the SEH
/// counter and releases rundown protection on every un-released slot so
/// `PsRemove*NotifyRoutine` can never hang on a leaked rundown count.
struct AcquiredSnapshot<T: Copy + PartialEq> {
    slots: [core::cell::Cell<Option<rundown::OwnedRundownGuard<NotifySlot<T>>>>; SLOTS],
    count: usize,
}

impl<T: Copy + PartialEq> AcquiredSnapshot<T> {
    fn item(&self, index: usize) -> Option<T> {
        let slot = self.slots[index].take()?;
        let item = slot.item;
        self.slots[index].set(Some(slot));
        Some(item)
    }

    fn release(&self, index: usize) {
        drop(self.slots[index].take());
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
    crate::loader::with_module_view(routine as u64, |_module, image| {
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
) -> AcquiredSnapshot<T> {
    let slots: [core::cell::Cell<Option<rundown::OwnedRundownGuard<NotifySlot<T>>>>; SLOTS] =
        [const { core::cell::Cell::new(None) }; SLOTS];
    let mut count = 0usize;
    for slot in table.iter().flatten() {
        if let Some(guard) =
            rundown::OwnedRundownGuard::try_acquire(Arc::clone(slot), |s| &s.rundown)
        {
            slots[count].set(Some(guard));
            count += 1;
        }
    }
    AcquiredSnapshot { slots, count }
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
    let snapshot = {
        let tables = TABLES.lock();
        snapshot_acquired(&tables.process)
    };
    let creating = create_info.is_some();
    let info_ptr = match create_info {
        Some(info) => core::ptr::from_mut(info),
        None => core::ptr::null_mut(),
    };
    let proc_addr = process.addr();
    seh::drop_on_unwind(snapshot, |snap| {
        let mut result = STATUS_SUCCESS;
        for i in 0..snap.count {
            if !nt_success(result) {
                snap.release(i);
                continue;
            }
            let Some(entry) = snap.item(i) else {
                continue;
            };
            if entry.flags & EX != 0 {
                // SAFETY: registered via `PsSetCreateProcessNotifyRoutineEx*`;
                // rundown in `snap` keeps the driver image alive through the call.
                unsafe {
                    seh::call(
                        entry.routine,
                        [
                            proc_addr,
                            crate::rt::usize_from_u64(pid),
                            info_ptr.addr(),
                            0,
                        ],
                        &Guard::Nothing,
                    );
                }
                snap.release(i);
                if !info_ptr.is_null() {
                    // SAFETY: `info_ptr` came from a valid `&mut PS_CREATE_NOTIFY_INFO`.
                    let st = unsafe { (*info_ptr).CreationStatus };
                    if !nt_success(st) {
                        result = st;
                    }
                }
            } else {
                // SAFETY: registered via `PsSetCreateProcessNotifyRoutine`;
                // rundown in `snap` keeps the driver image alive through the call.
                unsafe {
                    seh::call(
                        entry.routine,
                        [
                            crate::rt::usize_from_u64(parent_pid),
                            crate::rt::usize_from_u64(pid),
                            usize::from(creating),
                            0,
                        ],
                        &Guard::Nothing,
                    );
                }
                snap.release(i);
            }
        }
        result
    })
}

/// Dispatch registered thread-creation or thread-exit notify routines at `PASSIVE_LEVEL`.
#[allow(dead_code)]
pub(crate) fn dispatch_thread(pid: u64, tid: u64, create: bool) {
    let snapshot = {
        let tables = TABLES.lock();
        snapshot_acquired(&tables.thread)
    };
    seh::drop_on_unwind(snapshot, |snap| {
        for i in 0..snap.count {
            let Some(routine) = snap.item(i) else {
                continue;
            };
            // SAFETY: registered via `PsSetCreateThreadNotifyRoutine`; rundown
            // in `snap` keeps the driver image alive through the call.
            unsafe {
                seh::call(
                    routine,
                    [
                        crate::rt::usize_from_u64(pid),
                        crate::rt::usize_from_u64(tid),
                        usize::from(create),
                        0,
                    ],
                    &Guard::Nothing,
                );
            }
            snap.release(i);
        }
    });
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
        ImageBase: if load.system_mode {
            // System-mode driver image base mapped in kernel VA space;
            // `PLOAD_IMAGE_NOTIFY_ROUTINE` callbacks legally dereference it.
            crate::rt::usize_from_u64(load.base) as *mut core::ffi::c_void
        } else {
            nk_ntabi::UserVa::from_u64(load.base).as_mut_ptr()
        },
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
    let snapshot = {
        let tables = TABLES.lock();
        snapshot_acquired(&tables.image)
    };
    seh::drop_on_unwind(snapshot, |snap| {
        for i in 0..snap.count {
            let Some(routine) = snap.item(i) else {
                continue;
            };
            // SAFETY: registered via `PsSetLoadImageNotifyRoutine`; rundown in
            // `snap` keeps the driver image alive through the call.
            unsafe {
                seh::call(
                    routine,
                    [
                        full_image_name.addr(),
                        crate::rt::usize_from_u64(pid),
                        image_info.addr(),
                        0,
                    ],
                    &Guard::Nothing,
                );
            }
            snap.release(i);
        }
    });
}
