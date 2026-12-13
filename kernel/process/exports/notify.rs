//! WDK driver DDI exports extracted from `kernel/process/notify.rs`.

#![allow(non_snake_case)]

use super::super::notify::*;
use core::ffi::c_void;
use nk_ntabi::status::*;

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
